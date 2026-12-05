package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/csmith/envflag/v2"
	"github.com/csmith/slogflags"
	"github.com/gorilla/mux"
	"github.com/greboid/registryauth/auth"
	"github.com/greboid/registryauth/certs"
	"github.com/greboid/registryauth/listing"
	"github.com/greboid/registryauth/login"
)

var (
	dataDirectory = flag.String("data-dir", filepath.Join(".", "data"), "Data directory")
	certPath      = ""
	keyPath       = ""
)

func main() {
	envflag.Parse()
	logger := slogflags.Logger(slogflags.WithSetDefault(true))
	certPath, keyPath = certs.GetCertPaths(*dataDirectory)
	users, err := auth.ParseUsers(*auth.UserInput)
	if err != nil {
		slog.Error("Unable to parse users", "error", err)
		os.Exit(1)
	}
	authServer := &auth.Server{
		Users:          users,
		PublicPrefixes: auth.ParsePrefixes(*auth.PublicPrefixes),
		Issuer:         *auth.Issuer,
		Realm:          *auth.Realm,
		Service:        *auth.Service,
		CertPath:       certPath,
		KeyPath:        keyPath,
		Port:           *auth.ServerPort,
		Debug:          logger.Enabled(context.Background(), slog.LevelDebug),
		Router:         mux.NewRouter(),
	}
	err = authServer.Initialise()
	if err != nil {
		slog.Error("Unable to initialise server", "error", err)
		os.Exit(1)
	}
	authenticator, err := login.New(login.Config{
		Issuer:       *login.Issuer,
		ClientID:     *login.ClientID,
		ClientSecret: *login.ClientSecret,
		ExternalURL:  *login.ExternalURL,
		Group:        *login.Group,
		RequireLogin: *login.RequireLogin,
	})
	if err != nil {
		slog.Error("Unable to configure login", "error", err)
		os.Exit(1)
	}
	lister := listing.NewLister(authServer.PublicPrefixes, authServer.GetFullAccessToken)
	if authenticator != nil {
		// Must be routed before the lister's catch-all repository route.
		authenticator.AddRoutes(authServer.Router)
		lister.Login = authenticator
	}
	lister.Initialise(authServer.Router)
	slog.Info("Server started")
	err = authServer.StartAndWait()
	if err != nil {
		slog.Error("Server ended", "error", err)
	} else {
		slog.Info("Server ended")
	}
}
