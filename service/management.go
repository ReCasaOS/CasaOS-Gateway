package service

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/ReCasaOS/CasaOS-Common/model"
	"github.com/ReCasaOS/CasaOS-Common/utils/logger"
	"github.com/ReCasaOS/CasaOS-Gateway/common"
	"github.com/ReCasaOS/CasaOS-Gateway/pkg/guard"
	"go.uber.org/zap"
)

const RoutesFile = "routes.json"

type Management struct {
	// path routes are written by every service as it starts, while requests are served
	pathMu              sync.RWMutex
	pathTargetMap       map[string]string
	pathReverseProxyMap map[string]*httputil.ReverseProxy

	// host routes are written by the core process while requests are served
	hostMu        sync.RWMutex
	hostTargetMap map[string]string
	hostProxyMap  map[string]*httputil.ReverseProxy

	// the owner's domains, pushed whole by the core; their challenges come and go while requests are served
	domainMu        sync.RWMutex
	domains         map[string]*domainRoute
	dashboardPublic bool
	domainsPath     string // "" until LoadDomains: nothing is saved
	domainsUnread   bool   // the saved list did not read at start: the dashboard is closed until a push

	State *State
	Guard *guard.Guard // set by whoever builds the service; the routes need it

	TLSDir        string             // the gateway's certificates; the owner's own is imported there
	TLSFromConfig bool               // gateway.ini gives the public port its certificate: no HTTPS port, nothing imported is served
	Picker        *common.CertPicker // set once the gateway's listeners have one; nil before, or when it could not be built
}

func NewManagementService(state *State) *Management {
	routesFilepath := filepath.Join(state.GetRuntimePath(), RoutesFile)

	// try to load routes from routes.json
	pathTargetMap, err := loadPathTargetMapFrom(routesFilepath)
	if err != nil {
		logger.Error("Failed to load routes", zap.Any("error", err), zap.Any("filepath", routesFilepath))
		pathTargetMap = make(map[string]string)
	}

	pathReverseProxyMap := make(map[string]*httputil.ReverseProxy)

	for path, target := range pathTargetMap {
		targetURL, err := url.Parse(target)
		if err != nil {
			logger.Error("Failed to parse target", zap.Any("error", err), zap.String("target", target))
			continue
		}
		pathReverseProxyMap[path] = httputil.NewSingleHostReverseProxy(targetURL)
	}

	hostsFilepath := filepath.Join(state.GetRuntimePath(), HostsFile)

	// a missing hosts.json is normal: nothing is shared yet
	hostTargetMap, err := loadPathTargetMapFrom(hostsFilepath)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			logger.Error("Failed to load hosts", zap.Any("error", err), zap.Any("filepath", hostsFilepath))
		}
		hostTargetMap = make(map[string]string)
	}

	hostProxyMap := make(map[string]*httputil.ReverseProxy)
	for host, target := range hostTargetMap {
		targetURL, err := parseHostTarget(target)
		if err != nil {
			logger.Error("Failed to parse host target", zap.Any("error", err), zap.String("host", host))
			continue
		}
		hostProxyMap[host] = newHostProxy(targetURL)
	}

	return &Management{
		pathTargetMap:       pathTargetMap,
		pathReverseProxyMap: pathReverseProxyMap,
		hostTargetMap:       hostTargetMap,
		hostProxyMap:        hostProxyMap,
		State:               state,
	}
}

func (g *Management) CreateRoute(route *model.Route) error {
	url, err := url.Parse(route.Target)
	if err != nil {
		return err
	}

	g.pathMu.Lock()
	defer g.pathMu.Unlock()
	g.pathTargetMap[route.Path] = route.Target
	g.pathReverseProxyMap[route.Path] = httputil.NewSingleHostReverseProxy(url)

	routesFilePath := filepath.Join(g.State.GetRuntimePath(), RoutesFile)

	err = savePathTargetMapTo(routesFilePath, g.pathTargetMap)
	if err != nil {
		return err
	}

	return nil
}

func (g *Management) GetRoutes() []*model.Route {
	g.pathMu.RLock()
	defer g.pathMu.RUnlock()

	routes := make([]*model.Route, 0)

	for path, target := range g.pathTargetMap {
		routes = append(routes, &model.Route{
			Path:   path,
			Target: target,
		})
	}

	return routes
}

// HasRoute is true when path is a route key itself, not merely under one.
func (g *Management) HasRoute(path string) bool {
	g.pathMu.RLock()
	defer g.pathMu.RUnlock()
	_, ok := g.pathReverseProxyMap[path]
	return ok
}

func (g *Management) GetProxy(path string) *httputil.ReverseProxy {
	g.pathMu.RLock()
	defer g.pathMu.RUnlock()

	// sort paths by length in descending order
	// (without this step, a path like "/abcd" can potentially be matched with "/ab")
	paths := getSortedKeys(g.pathReverseProxyMap)

	for _, p := range paths {
		if strings.HasPrefix(path, p) {
			return g.pathReverseProxyMap[p]
		}
	}
	return nil
}

func (g *Management) GetGatewayPort() string {
	return g.State.GetGatewayPort()
}

func (g *Management) SetGatewayPort(port string) error {
	if err := g.State.SetGatewayPort(port); err != nil {
		return err
	}

	return nil
}

func (g *Management) GetHTTPSPort() string {
	return g.State.GetHTTPSPort()
}

func (g *Management) SetHTTPSPort(port string) error {
	return g.State.SetHTTPSPort(port)
}

func getSortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))

	for key := range m {
		keys = append(keys, key)
	}

	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })

	return keys
}

func loadPathTargetMapFrom(routesFilepath string) (map[string]string, error) {
	content, err := os.ReadFile(routesFilepath)
	if err != nil {
		return nil, err
	}

	pathTargetMap := make(map[string]string)
	err = json.Unmarshal(content, &pathTargetMap)
	if err != nil {
		return nil, err
	}

	return pathTargetMap, nil
}

func savePathTargetMapTo(routesFilepath string, pathTargetMap map[string]string) error {
	content, err := json.Marshal(pathTargetMap)
	if err != nil {
		return err
	}

	return os.WriteFile(routesFilepath, content, 0o600)
}
