package main

import (
	"context"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/ReCasaOS/CasaOS-Common/external"
	"github.com/ReCasaOS/CasaOS-Common/model"
	"github.com/ReCasaOS/CasaOS-Common/utils/constants"
	"github.com/ReCasaOS/CasaOS-Common/utils/logger"
	"github.com/coreos/go-systemd/daemon"

	"github.com/ReCasaOS/CasaOS-Gateway/common"
	"github.com/ReCasaOS/CasaOS-Gateway/pkg"
	"github.com/ReCasaOS/CasaOS-Gateway/pkg/guard"
	"github.com/ReCasaOS/CasaOS-Gateway/route"
	"github.com/ReCasaOS/CasaOS-Gateway/service"
	"go.uber.org/fx"
	"go.uber.org/zap"
)

const localhost = "127.0.0.1"

var (
	commit = "private build"
	date   = "private build"

	_state           *service.State
	_gateway         *http.Server
	_gatewayTLS      common.TLSConfig
	_httpsMu         sync.Mutex // reloadHTTPS runs from the management API: two calls must not overlap
	_httpsServer     *http.Server
	_httpsPortServed string
	_gatewayAddress  string
	_dataPath        string
	_geoPath         string
	_guard           *guard.Guard
	_picker          *common.CertPicker // nil when it could not be built: see the gateway hook
	_tlsDir          = filepath.Join(constants.DefaultDataPath, "tls")

	_managementServiceReady = make(chan struct{})
	_gatewayServiceReady    = make(chan struct{})

	//go:embed build/sysroot/etc/casaos/gateway.ini.sample
	_confSample string
)

// setup runs from main, not init, so the tests of this package can run without flags or /etc/casaos.
func setup() {
	versionFlag := flag.Bool("v", false, "version")
	wwwPathFlag := flag.String("w", filepath.Join(constants.DefaultDataPath, "www"), "www path")
	flag.Parse()

	if *versionFlag {
		fmt.Printf("v%s\n", common.Version)
		os.Exit(0)
	}

	println("git commit:", commit)
	println("build date:", date)

	_state = service.NewState()

	if err := common.EnsureGatewayConfig(_confSample); err != nil {
		panic(err)
	}

	config, err := common.LoadConfig()
	if err != nil {
		panic(err)
	}

	logger.LogInit(
		config.GetString(common.ConfigKeyLogPath),
		config.GetString(common.ConfigKeyLogSaveName),
		config.GetString(common.ConfigKeyLogFileExt),
	)

	runtimePath := config.GetString(common.ConfigKeyRuntimePath)
	if err := _state.SetRuntimePath(runtimePath); err != nil {
		logger.Error("Failed to set runtime path", zap.Any("error", err), zap.Any(common.ConfigKeyRuntimePath, runtimePath))
		panic(err)
	}

	_dataPath = config.GetString(common.ConfigKeyDataPath)
	_geoPath = config.GetString(common.ConfigKeyGeoPath)

	gatewayPort := config.GetString(common.ConfigKeyGatewayPort)
	if err := _state.SetGatewayPort(gatewayPort); err != nil {
		logger.Error("Failed to set gateway port", zap.Any("error", err), zap.Any(common.ConfigKeyGatewayPort, gatewayPort))
		panic(err)
	}

	_gatewayTLS = common.TLSConfig{
		CertFile: config.GetString(common.ConfigKeyGatewayTLSCert),
		KeyFile:  config.GetString(common.ConfigKeyGatewayTLSKey),
	}

	// A bad value stops the start with the key and the value in the log, rather
	// than binding something nobody meant.
	if _gatewayAddress, err = common.ParseGatewayAddress(config.GetString(common.ConfigKeyGatewayAddress)); err != nil {
		logger.Error("Invalid gateway address", zap.Error(err))
		panic(err)
	}

	_ = _state.SetHTTPSPort(config.GetString(common.ConfigKeyGatewayHTTPSPort))       // nothing is registered yet: this only stores it
	_ = _state.SetHTTPSRedirect(config.GetBool(common.ConfigKeyGatewayHTTPSRedirect)) // the same

	if err := _state.SetWWWPath(*wwwPathFlag); err != nil {
		logger.Error("Failed to set www path", zap.Any("error", err), zap.String("wwwpath", *wwwPathFlag))
		panic(err)
	}

	if err := checkPrequisites(_state); err != nil {
		logger.Error("Failed to check prequisites", zap.Any("error", err))
		panic(err)
	}

	// the management API changes these from concurrent requests; viper is not safe for that
	var configMu sync.Mutex
	save := func(key string, value any) error {
		configMu.Lock()
		defer configMu.Unlock()
		return common.SaveConfig(config, key, value)
	}

	_state.OnGatewayPortChange(func(port string) error {
		return save(common.ConfigKeyGatewayPort, port)
	})

	_state.OnHTTPSPortChange(func(port string) error {
		return save(common.ConfigKeyGatewayHTTPSPort, port)
	})

	_state.OnHTTPSRedirectChange(func(on bool) error {
		return save(common.ConfigKeyGatewayHTTPSRedirect, on)
	})
}

func main() {
	setup()

	pidFilename, err := writePidFile(_state.GetRuntimePath())
	if err != nil {
		logger.Error("Failed to write pid file to runtime path", zap.Any("error", err), zap.Any("runtimePath", _state.GetRuntimePath()))
		panic(err)
	}

	defer cleanupFiles(
		_state.GetRuntimePath(),
		pidFilename, external.ManagementURLFilename, external.StaticURLFilename, common.ShareAddrFilename,
	)

	// the guard's bans are written within 30 s, its journal alone within 10 minutes, and all once more on the way out
	defer func() {
		if _guard != nil {
			if err := _guard.Flush(); err != nil {
				logger.Error("Failed to save guard state", zap.Error(err))
			}
		}
	}()

	defer func() {
		if _gateway != nil {
			if err := _gateway.Shutdown(context.Background()); err != nil {
				logger.Error("Failed to stop gateway", zap.Any("error", err))
			}
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	kill := make(chan os.Signal, 1)
	signal.Notify(kill, syscall.SIGTERM, syscall.SIGINT)

	go func() {
		<-kill
		cancel()
	}()

	go func() {
		<-_managementServiceReady
		<-_gatewayServiceReady

		if supported, err := daemon.SdNotify(false, daemon.SdNotifyReady); err != nil {
			logger.Error("Failed to notify systemd that gateway is ready", zap.Any("error", err))
		} else if supported {
			logger.Info("Notified systemd that gateway is ready")
		} else {
			logger.Info("This process is not running as a systemd service.")
		}
	}()

	app := fx.New(
		fx.Provide(func() *service.State { return _state }),
		fx.Provide(func(state *service.State) (*service.Management, error) {
			m := service.NewManagementService(state)
			m.TLSDir, m.TLSFromConfig = _tlsDir, _gatewayTLS.Enabled()
			if err := m.LoadDomains(_dataPath); err != nil { // the core pushes them again within a minute of its start
				logger.Error("Failed to load the domains", zap.Error(err))
			}

			var err error
			m.Guard, err = guard.New(state.GetRuntimePath(), _dataPath, _geoPath, time.Now)
			_guard = m.Guard

			go func() {
				for range time.Tick(30 * time.Second) {
					if err := m.Guard.FlushDue(); err != nil {
						logger.Error("Failed to save guard state", zap.Error(err))
					}
				}
			}()

			return m, err
		}),
		fx.Provide(route.NewManagementRoute),
		fx.Provide(route.NewGatewayRoute),
		fx.Provide(route.NewStaticRoute),
		fx.Invoke(run),
	)

	if err := app.Start(ctx); err != nil {
		if err != context.Canceled {
			logger.Error("Failed to start gateway", zap.Any("error", err))
		}
	}
}

func run(
	lifecycle fx.Lifecycle,
	management *service.Management,
	managementRoute *route.ManagementRoute,
	gatewayRoute *route.GatewayRoute,
	staticRoute *route.StaticRoute,
) {
	// management server
	lifecycle.Append(
		fx.Hook{
			OnStart: func(context.Context) error {
				listener, err := net.Listen("tcp", net.JoinHostPort(localhost, "0"))
				if err != nil {
					return err
				}

				managementServer := &http.Server{
					Handler:           managementRoute.GetRoute(),
					ReadHeaderTimeout: 5 * time.Second,
				}

				// The secret of this boot goes down before the address does: a
				// service that finds the address finds the secret too.
				if err := external.WriteInternalSecret(_state.GetRuntimePath()); err != nil {
					return err
				}

				urlFilePath, err := writeAddressFile(_state.GetRuntimePath(), external.ManagementURLFilename, "http://"+listener.Addr().String())
				if err != nil {
					return err
				}

				go func() {
					logger.Info("Management service is listening...",
						zap.Any("address", listener.Addr().String()),
						zap.Any("filepath", urlFilePath),
					)
					err := managementServer.Serve(listener)
					if err != nil {
						logger.Error("management server error", zap.Any("error", err))
						os.Exit(1)
					}
				}()

				if err := management.CreateRoute(&model.Route{
					Path:   "/v1/gateway/port",
					Target: "http://" + listener.Addr().String(),
				}); err != nil {
					return err
				}

				if err := management.CreateRoute(&model.Route{
					Path:   "/v1/gateway/httpsport",
					Target: "http://" + listener.Addr().String(),
				}); err != nil {
					return err
				}

				for _, path := range []string{"/v1/gateway/certificate", "/v1/gateway/httpsredirect"} {
					if err := management.CreateRoute(&model.Route{Path: path, Target: "http://" + listener.Addr().String()}); err != nil {
						return err
					}
				}

				_managementServiceReady <- struct{}{}

				return nil
			},
		},
	)

	// gateway service
	lifecycle.Append(
		fx.Hook{
			OnStart: func(ctx context.Context) error {
				// systemd starts us after network.target, which is not "the address is up".
				if err := common.WaitForGatewayAddress(ctx, _gatewayAddress, 30*time.Second); err != nil {
					return err
				}

				route := gatewayRoute.GetRoute()

				// Not fatal: without a picker every TLS port serves its pair from files as before
				// and the share listener stays closed.
				def, err := _gatewayTLS, error(nil)
				if !def.Enabled() {
					def, err = common.SelfSigned(_tlsDir)
				}
				if err == nil {
					if _picker, err = common.NewCertPicker(def, _tlsDir); err == nil {
						_picker.Domain = management.DomainCertFile // before any listener serves
					}
				}
				if err != nil {
					logger.Warn("No certificate picker: TLS ports serve their own pair, shared apps are not served", zap.Error(err))
				} else {
					management.Picker = _picker
				}

				if _state.GetGatewayPort() == "" {
					// check if a port is available starting from port 80/8080
					portsToCheck := []int{}
					for i := 80; i < 90; i++ {
						portsToCheck = append(portsToCheck, i)
					}

					for i := 8080; i < 8090; i++ {
						portsToCheck = append(portsToCheck, i)
					}

					port := ""
					for _, p := range portsToCheck {
						port = fmt.Sprintf("%d", p)
						logger.Info("Checking if port is available...", zap.Any("port", port))
						if listener, err := net.Listen("tcp", net.JoinHostPort(_gatewayAddress, port)); err == nil {
							if err = listener.Close(); err != nil {
								logger.Error("Failed to close listener", zap.Any("error", err), zap.Any("port", port))
								continue
							}
							break
						}
					}

					if port == "" {
						return errors.New("No port available for gateway to use")
					}

					if err := _state.SetGatewayPort(port); err != nil {
						return err
					}
				}

				_state.OnGatewayPortChange(func(port string) error {
					return reloadGateway(port, route)
				})

				if err := reloadGateway(_state.GetGatewayPort(), route); err != nil {
					return err
				}

				// Not fatal: a port somebody else holds is logged and the plain port carries on.
				if !_gatewayTLS.Enabled() {
					if err := reloadHTTPS(_state.GetHTTPSPort(), route); err != nil {
						logger.Warn("HTTPS is not served", zap.Error(err))
					}
				}

				_state.OnHTTPSPortChange(func(port string) error {
					return reloadHTTPS(port, route)
				})

				_gatewayServiceReady <- struct{}{}

				return nil
			},
		})

	// share listener: the tunnel's visitor connections, piped in by the core. Before the static
	// hook, whose OnStart never returns. Not fatal: the dashboard does not depend on it.
	lifecycle.Append(fx.Hook{
		OnStart: func(context.Context) error {
			if _picker == nil {
				logger.Warn("Shared apps are not served: no certificate picker")
				return nil
			}
			if _, err := serveShare(_state.GetRuntimePath(), _picker.Config(), gatewayRoute.GetShareRoute()); err != nil {
				logger.Warn("Shared apps are not served", zap.Error(err))
			}
			return nil
		},
	})

	// static web
	lifecycle.Append(fx.Hook{
		OnStart: func(ctx context.Context) error {
			listener, err := net.Listen("tcp", net.JoinHostPort(localhost, "0"))
			if err != nil {
				return err
			}

			staticServer := &http.Server{
				Handler:           staticRoute.GetRoute(),
				ReadHeaderTimeout: 5 * time.Second,
			}

			target := "http://" + listener.Addr().String()

			urlFilePath, err := writeAddressFile(_state.GetRuntimePath(), external.StaticURLFilename, target)
			if err != nil {
				return err
			}

			if err := management.CreateRoute(&model.Route{
				Path:   "/",
				Target: target,
			}); err != nil {
				return err
			}

			logger.Info(
				"Static web service is listening...",
				zap.Any("address", listener.Addr().String()),
				zap.Any("filepath", urlFilePath),
			)
			return staticServer.Serve(listener)
		},
	})
}

func reloadGateway(port string, route *http.ServeMux) error {
	// An IPv6 link-local address with a zone (fe80::1%eth0) binds, but the
	// health check URL below cannot carry the zone - use a global/ULA address.
	listener, err := net.Listen("tcp", net.JoinHostPort(_gatewayAddress, port))
	if err != nil {
		return err
	}

	addr := listener.Addr().String()

	if _gateway != nil && _gateway.Addr == addr {
		logger.Info("Port is the same as current running gateway - no change is required")
		return nil
	}

	if err := _gatewayTLS.Validate(); err != nil {
		listener.Close()

		return fmt.Errorf("gateway TLS certificate: %w", err)
	}

	// start new gateway
	gatewayNew := &http.Server{
		Addr:              addr,
		Handler:           route,
		ReadHeaderTimeout: 5 * time.Second,
	}

	if _gatewayTLS.Enabled() && _picker != nil {
		gatewayNew.TLSConfig = _picker.Config()
	}

	go func() {
		var err error
		if _gatewayTLS.Enabled() && _picker != nil {
			err = gatewayNew.ServeTLS(listener, "", "")
		} else if _gatewayTLS.Enabled() {
			err = gatewayNew.ServeTLS(listener, _gatewayTLS.CertFile, _gatewayTLS.KeyFile)
		} else {
			err = gatewayNew.Serve(listener)
		}

		if err != nil {
			if errors.Is(err, http.ErrServerClosed) {
				logger.Info("A gateway is stopped", zap.Any("address", gatewayNew.Addr))
				return
			}
			logger.Error("Error when serving a gateway", zap.Any("error", err), zap.Any("address", gatewayNew.Addr))
		}
	}()

	// test if gateway is running
	url := _gatewayTLS.Scheme() + "://" + addr + "/ping"
	if err := pkg.CheckURLWithRetry(url, 10); err != nil {
		gatewayNew.Close() // frees the port, so the same move can be tried again
		return err
	}

	logger.Info("New gateway is listening...", zap.Any("address", gatewayNew.Addr))

	// stop old gateway
	if _gateway != nil {
		gatewayOld := _gateway
		go func() {
			logger.Info("Stopping previous gateway in 1 seconds...", zap.Any("address", gatewayOld.Addr))
			time.Sleep(time.Second) // so that any request to the old gateway gets a response
			if err := gatewayOld.Shutdown(context.Background()); err != nil {
				logger.Error("Error when stopping previous gateway", zap.Any("error", err), zap.Any("address", gatewayOld.Addr))
			}
		}()
	}

	_gateway = gatewayNew

	return nil
}

func writePidFile(runtimePath string) (string, error) {
	filename := "gateway.pid"
	filepath := filepath.Join(runtimePath, filename)
	return filename, os.WriteFile(filepath, []byte(fmt.Sprintf("%d", os.Getpid())), 0o600)
}

func writeAddressFile(runtimePath string, filename string, address string) (string, error) {
	err := os.MkdirAll(runtimePath, 0o755)
	if err != nil {
		return "", err
	}

	filepath := filepath.Join(runtimePath, filename)
	return filepath, os.WriteFile(filepath, []byte(address), 0o600)
}

func cleanupFiles(runtimePath string, filenames ...string) {
	for _, filename := range filenames {
		err := os.Remove(filepath.Join(runtimePath, filename))
		if err != nil {
			logger.Error("Failed to cleanup file", zap.Any("error", err), zap.Any("filename", filename))
		}
	}
}

func checkPrequisites(state *service.State) error {
	path := state.GetRuntimePath()

	err := os.MkdirAll(path, 0o755)
	if err != nil {
		return fmt.Errorf("please ensure the owner of this service has write permission to that path %s", path)
	}

	return nil
}

// reloadHTTPS serves the same routes over HTTPS on port, with a certificate the
// gateway makes for itself, beside the plain port -- or on no port at all when
// it is "0", which frees 443 for a proxy of the administrator's own. The new
// listener is open before the old one is closed, so a port somebody else holds
// leaves things as they were. Not used when the administrator supplied a
// certificate: the plain port already serves HTTPS then.
func reloadHTTPS(port string, route *http.ServeMux) error {
	_httpsMu.Lock()
	defer _httpsMu.Unlock()

	if _gatewayTLS.Enabled() {
		return errors.New("the public port serves HTTPS with the certificate of gateway.ini: httpsport is not used")
	}

	port, err := common.ParseHTTPSPort(port)
	if err != nil {
		return err
	}

	if port == "" {
		port = common.DefaultHTTPSPort
	}

	if port == _state.GetGatewayPort() {
		return errors.New("the HTTPS port is the port of the plain gateway")
	}

	if port == "0" {
		stopHTTPS()
		logger.Info("HTTPS with a self-signed certificate is turned off (httpsport=0)")
		return nil
	}

	if _httpsServer != nil && _httpsPortServed == port {
		return nil
	}

	pair, err := common.SelfSigned(_tlsDir)
	if err != nil {
		return fmt.Errorf("could not make the gateway's own certificate: %w", err)
	}

	listener, err := net.Listen("tcp", net.JoinHostPort(_gatewayAddress, port))
	if err != nil {
		return fmt.Errorf("the HTTPS port %s is not available: %w", port, err)
	}

	server := &http.Server{
		Addr:              listener.Addr().String(),
		Handler:           route,
		ReadHeaderTimeout: 5 * time.Second,
	}

	certFile, keyFile := pair.CertFile, pair.KeyFile
	if _picker != nil {
		server.TLSConfig, certFile, keyFile = _picker.HTTPSConfig(), "", ""
	}

	go func() {
		if err := server.ServeTLS(listener, certFile, keyFile); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("Error when serving HTTPS", zap.Error(err), zap.String("address", server.Addr))
		}
	}()

	logger.Info("HTTPS is listening with the gateway's own certificate...",
		zap.String("address", server.Addr), zap.String("certificate", pair.CertFile))

	old := _httpsServer
	_httpsServer, _httpsPortServed = server, port
	_state.SetHTTPSServed(port)

	if old != nil {
		go func() {
			time.Sleep(time.Second) // so that a request on the old port gets its answer
			_ = old.Shutdown(context.Background())
		}()
	}

	return nil
}

func stopHTTPS() {
	if _httpsServer == nil {
		return
	}

	old := _httpsServer
	_httpsServer, _httpsPortServed = nil, ""
	_state.SetHTTPSServed("")

	go func() {
		time.Sleep(time.Second)
		_ = old.Shutdown(context.Background())
	}()
}
