package auth

import (
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/distribution/distribution/v3/registry/auth/token"
	"github.com/docker/libtrust"
	"golang.org/x/crypto/bcrypt"
)

var (
	PublicPrefixes = flag.String("public", "", "prefixes of public readable folders")
	UserInput      = flag.String("users", "", "Yaml formatted list of users")
	Realm          = flag.String("realm", "Registry", "Realm for the registry")
	Issuer         = flag.String("issuer", "Registry", "Issuer for the registry")
	Service        = flag.String("service", "Registry", "Service name for the registry")
)

type Request struct {
	User             string
	Password         string
	Service          string
	ApprovedScope    []*token.ResourceActions
	RequestedScope   []*token.ResourceActions
	validCredentials bool
}

type Response struct {
	Success bool
	Token   string `json:"token"`
}

func (s *Server) GetFullAccessToken(repository ...string) (string, error) {
	authRequest := &Request{
		User:     "internal",
		Password: "",
		Service:  s.Service,
		ApprovedScope: []*token.ResourceActions{
			{
				Type:    "registry",
				Name:    "catalog",
				Actions: []string{"*"},
			},
		},
		validCredentials: true,
	}
	for index := range repository {
		authRequest.ApprovedScope = append(authRequest.ApprovedScope, &token.ResourceActions{
			Type:    "repository",
			Name:    repository[index],
			Actions: []string{"*"},
		})
	}
	authToken, err := authRequest.getResponseToken(s.publicKey, s.privateKey, s.Issuer)
	if err != nil {
		return "", err
	}
	return authToken, err
}

func (s *Server) HandleAuth(writer http.ResponseWriter, request *http.Request) {
	authRequest := parseRequest(s.Users, request)
	err := authRequest.getApprovedScope(s.PublicPrefixes)
	if err != nil {
		writer.Header().Set("WWW-Authenticate", fmt.Sprintf(`Basic realm="%s"`, s.Realm))
		http.Error(writer, err.Error(), http.StatusUnauthorized)
		return
	}
	jwtToken, err := authRequest.getToken(s.publicKey, s.privateKey, s.Issuer)
	if err != nil {
		http.Error(writer, "authorise failed", http.StatusInternalServerError)
		return
	}
	_, _ = writer.Write(jwtToken)
}

func (r *Request) getApprovedScope(publicPrefixes []string) error {
	if len(r.RequestedScope) > 0 {
		r.ApprovedScope = authorise(publicPrefixes, r)
	} else if !r.validCredentials {
		slog.Warn("Authentication failed", "user", r.User)
		return fmt.Errorf("authentication failed")
	}
	return nil
}

func (r *Request) getResponseToken(publicKey libtrust.PublicKey, privateKey libtrust.PrivateKey, issuer string) (string, error) {
	responseToken, err := CreateToken(publicKey, privateKey, issuer, r)
	if err != nil {
		slog.Error("Unable to create token", "error", err)
		return "", err
	}
	return responseToken, nil
}

func (r *Request) getToken(publicKey libtrust.PublicKey, privateKey libtrust.PrivateKey, issuer string) ([]byte, error) {
	responseToken, err := r.getResponseToken(publicKey, privateKey, issuer)
	if err != nil {
		slog.Error("Unable to create token", "error", err)
		return nil, err
	}
	//Bodge access_token and token to support old clients, but not sure if I care
	result, _ := json.Marshal(&map[string]string{"access_token": responseToken, "token": responseToken})
	return result, nil
}

func parseRequest(users map[string]string, request *http.Request) *Request {
	authRequest := &Request{}
	authRequest.User, authRequest.Password = getAuth(request)
	authRequest.Service = parseRequestService(request)
	scopeString := parseRequestScope(request)
	authRequest.RequestedScope = parseScope(scopeString)
	authRequest.validCredentials = authenticate(users, authRequest)
	slog.Debug("Auth request", "user", authRequest.User, "service", authRequest.Service, "rawScope", scopeString, "validCreds", authRequest.validCredentials)
	for _, scope := range authRequest.RequestedScope {
		slog.Debug("Requested scope", "type", scope.Type, "name", scope.Name, "class", scope.Class, "actions", scope.Actions)
	}
	return authRequest
}

func parseRequestScope(request *http.Request) string {
	if request.Method == http.MethodGet {
		return strings.Join(request.URL.Query()["scope"], " ")
	} else if request.Method == http.MethodPost {
		return request.FormValue("scope")
	}
	return ""
}

func parseRequestService(request *http.Request) string {
	if request.Method == http.MethodGet {
		return request.URL.Query().Get("service")
	} else if request.Method == http.MethodPost {
		return request.FormValue("service")
	}
	return ""
}

func getAuth(request *http.Request) (string, string) {
	user, password, haveBasicAuth := request.BasicAuth()
	if haveBasicAuth {
		return user, password
	} else if request.Method == http.MethodPost {
		formUser := request.FormValue("username")
		formPass := request.FormValue("password")
		if formUser != "" && formPass != "" {
			return formUser, formPass
		}
	}
	return "", ""
}

func parseScope(scopes string) []*token.ResourceActions {
	resourceActions := make([]*token.ResourceActions, 0)
	scopeParts := strings.SplitSeq(scopes, " ")
	for scope := range scopeParts {
		if !strings.ContainsRune(scope, ':') {
			continue
		}
		splitScope := strings.Split(scope, ":")
		if len(splitScope) <= 2 {
			continue
		}
		resourceActions = append(resourceActions, &token.ResourceActions{
			Type:    splitScope[0],
			Name:    strings.Join(splitScope[1:len(splitScope)-1], ":"),
			Actions: strings.Split(splitScope[len(splitScope)-1], ","),
		})
	}
	return resourceActions
}

func authenticate(users map[string]string, request *Request) bool {
	password, ok := users[request.User]
	if !ok {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(password), []byte(request.Password)) == nil
}

func IsScopePublic(publicPrefixes []string, scopeItem *token.ResourceActions) bool {
	if scopeItem.Type != "repository" {
		return false
	}
	for _, publicPrefix := range publicPrefixes {
		if publicPrefix == "" {
			continue
		}
		var folderPrefix string
		if publicPrefix == "/" {
			folderPrefix = ""
		} else {
			folderPrefix = publicPrefix
		}
		if strings.HasPrefix(scopeItem.Name, folderPrefix) {
			return true
		}
	}
	return false
}

func sanitiseScope(scope *token.ResourceActions, isPublic bool, validCredentials bool) *token.ResourceActions {
	newScope := &token.ResourceActions{
		Type:    scope.Type,
		Class:   scope.Class,
		Name:    scope.Name,
		Actions: scope.Actions,
	}
	if validCredentials {
		slog.Debug("Scope approved (valid creds)", "type", newScope.Type, "name", newScope.Name, "class", newScope.Class, "actions", newScope.Actions)
		return newScope
	}
	if !isPublic {
		slog.Debug("Scope rejected (not public, no valid creds)", "type", scope.Type, "name", scope.Name)
		return nil
	}
	if len(scope.Actions) > 1 || scope.Actions[0] != "pull" {
		newScope.Actions = []string{"pull"}
		slog.Debug("Scope restricted to pull (public, no creds)", "type", scope.Type, "name", scope.Name)
		return newScope
	}
	slog.Debug("Scope approved (public pull)", "type", scope.Type, "name", scope.Name)
	return newScope
}

func authorise(publicPrefixes []string, request *Request) []*token.ResourceActions {
	approvedScopes := make([]*token.ResourceActions, 0)
	for _, scopeItem := range request.RequestedScope {
		if scope := sanitiseScope(scopeItem, IsScopePublic(publicPrefixes, scopeItem), request.validCredentials); scope != nil {
			slog.Debug("Approving scope", "scope", scope)
			approvedScopes = append(approvedScopes, scope)
		}
	}
	return approvedScopes
}
