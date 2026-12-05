package listing

import (
	"embed"
	"flag"
	"html/template"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/distribution/distribution/v3/registry/auth/token"
	"github.com/gorilla/mux"
	"github.com/greboid/registryauth/auth"
)

var (
	ShowIndex       = flag.Bool("show-index", false, "Show an index page, rather than just a 200 response")
	ShowListings    = flag.Bool("show-listings", true, "Index page lists public repositories")
	PullHostname    = flag.String("pull-hostname", "", "Hostname to show on listings and info page, will default to the request hostname")
	RegistryHost    = flag.String("registry-host", "http://localhost:8080", "The URL of the registry being listed")
	RefreshInterval = flag.Duration("refresh-interval", 60*time.Second, "The time between registry refreshes")
)

//go:embed templates
var templates embed.FS

type Lister struct {
	templates      *template.Template
	TokenProvider  TokenProvider
	PublicPrefixes []string
	Login          Login
	// snapshot holds the latest poll result; written by the refresher goroutine, read by handlers.
	snapshot atomic.Value
}

type listingSnapshot struct {
	repositories *RepositoryList
	lastPoll     time.Time
}

func (s *Lister) storeSnapshot(repositories *RepositoryList) {
	s.snapshot.Store(listingSnapshot{repositories: repositories, lastPoll: time.Now()})
}

type TokenProvider func(...string) (string, error)

type Login interface {
	User(request *http.Request) string
	Protect(next http.HandlerFunc) http.HandlerFunc
}

type Session struct {
	LoginEnabled bool
	User         string
	ReturnTo     string
}

type RepositoryList struct {
	Repositories []*Repository
}

type Repository struct {
	Name   string
	Public bool
	Tags   []Tag
}

type Tag struct {
	Name string
	SHA  string
	Size int
}

type ListingIndex struct {
	Title        string
	Repositories *RepositoryList
	LastPolled   time.Time
	Session      Session
}

type RepositoryDetails struct {
	Title      string
	Repository *Repository
	LastPolled time.Time
	Session    Session
}

type Index struct {
	Title   string
	Session Session
}

func NewLister(publicPrefixes []string, getFullToken func(repository ...string) (string, error)) *Lister {
	lister := &Lister{
		TokenProvider:  getFullToken,
		PublicPrefixes: publicPrefixes,
	}
	return lister
}

func (s *Lister) Initialise(router *mux.Router) {
	s.addRoutes(router)
}

func (s *Lister) start() {
	go func() {
		slog.Info("Refreshing repositories")
		s.storeSnapshot(s.getRepositories())
		slog.Info("Repository list refreshed")
		ticker := time.NewTicker(*RefreshInterval)
		defer ticker.Stop()
		for range ticker.C {
			slog.Debug("Refreshing repositories")
			s.storeSnapshot(s.getRepositories())
			slog.Debug("Repository list refreshed")
		}
	}()
}

func (s *Lister) getRepositories() *RepositoryList {
	repositoryNames, err := s.getRepositoryNames()
	if err != nil {
		slog.Error("Unable to get repository names", "error", err)
		return nil
	}
	repositoryList := &RepositoryList{}
	for index := range repositoryNames {
		repoInfo, err := s.getRepoInfo(repositoryNames[index])
		if err == nil {
			repositoryList.Repositories = append(repositoryList.Repositories, repoInfo)
		} else {
			slog.Warn("Unable to get repository info", "repository", repositoryNames[index], "error", err)
		}
	}
	return repositoryList
}

func (s *Lister) getRepoInfo(repository string) (*Repository, error) {
	distRepo, err := getTagList(repository, s.TokenProvider)
	if err != nil {
		return nil, err
	}
	taggedRepository, err := s.getTaggedRepository(distRepo)
	if err != nil {
		return nil, err
	}
	return taggedRepository, nil
}

func (s *Lister) getTaggedRepository(repository *DistributionRepository) (*Repository, error) {
	repo := &Repository{
		Name:   repository.Name,
		Public: s.isPublic(repository.Name),
	}
	for index := range repository.Tags {
		manifest, err := getRepositoryManifest(repository.Name, repository.Tags[index], s.TokenProvider)
		if err != nil {
			slog.Warn("Unable to get manifest for tag", "repository", repository.Name, "tag", repository.Tags[index], "error", err)
			repo.Tags = append(repo.Tags, Tag{
				Name: repository.Tags[index],
				SHA:  "error",
			})
			continue
		}
		repo.Tags = append(repo.Tags, Tag{
			Name: repository.Tags[index],
			SHA:  manifest.SHA,
			Size: manifest.Size,
		})
	}
	return repo, nil
}

func (s *Lister) isPublic(repository string) bool {
	return auth.IsScopePublic(s.PublicPrefixes, &token.ResourceActions{
		Type:    "repository",
		Name:    repository,
		Actions: []string{"pull"},
	})
}

func (s *Lister) getRepositoryNames() ([]string, error) {
	catalog, err := getCatalog(s.TokenProvider)
	if err != nil {
		return nil, err
	}
	var names []string
	for index := range catalog.Repositories {
		if s.Login != nil || s.isPublic(catalog.Repositories[index]) {
			names = append(names, catalog.Repositories[index])
		}
	}
	return names, nil
}
