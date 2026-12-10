package route

import (
	"crypto/ecdsa"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ReCasaOS/CasaOS-Common/external"
	"github.com/ReCasaOS/CasaOS-Common/model"
	"github.com/ReCasaOS/CasaOS-Common/utils/common_err"
	"github.com/ReCasaOS/CasaOS-Common/utils/jwt"
	"github.com/ReCasaOS/CasaOS-Common/utils/logger"
	"github.com/ReCasaOS/CasaOS-Gateway/common"
	"github.com/ReCasaOS/CasaOS-Gateway/pkg/guard"
	"github.com/ReCasaOS/CasaOS-Gateway/service"
	echojwt "github.com/labstack/echo-jwt/v4"
	"github.com/labstack/echo/v4"
	echo_middleware "github.com/labstack/echo/v4/middleware"
	"go.uber.org/zap"
)

type ManagementRoute struct {
	management *service.Management
	certMu     sync.Mutex // an import, a removal and turning the redirect on, one at a time
}

func NewManagementRoute(management *service.Management) *ManagementRoute {
	return &ManagementRoute{
		management: management,
	}
}

func (m *ManagementRoute) GetRoute() http.Handler {
	e := echo.New()

	// The caller's address is the connection's, never a header. A request the gateway proxied from
	// its public port (it always adds X-Forwarded-For) comes from outside the box: no address.
	direct := echo.ExtractIPDirect()
	e.IPExtractor = func(r *http.Request) string {
		if r.Header.Get(echo.HeaderXForwardedFor) != "" {
			return ""
		}
		return direct(r)
	}

	e.Use((echo_middleware.CORSWithConfig(echo_middleware.CORSConfig{
		AllowOrigins:     []string{"*"},
		AllowMethods:     []string{echo.POST, echo.GET, echo.OPTIONS, echo.PUT, echo.DELETE},
		AllowHeaders:     []string{echo.HeaderAuthorization, echo.HeaderContentLength, echo.HeaderXCSRFToken, echo.HeaderContentType, echo.HeaderAccessControlAllowOrigin, echo.HeaderAccessControlAllowHeaders, echo.HeaderAccessControlAllowMethods, echo.HeaderConnection, echo.HeaderOrigin, echo.HeaderXRequestedWith},
		ExposeHeaders:    []string{echo.HeaderContentLength, echo.HeaderAccessControlAllowOrigin, echo.HeaderAccessControlAllowHeaders},
		MaxAge:           172800,
		AllowCredentials: true,
	})))

	e.Use(echo_middleware.Gzip())

	e.GET("/ping", func(ctx echo.Context) error {
		return ctx.JSON(http.StatusOK, echo.Map{
			"message": "pong from management service",
		})
	})

	m.buildV1Group(e)

	return e
}

func (m *ManagementRoute) buildV1Group(e *echo.Echo) {
	v1Group := e.Group("/v1")

	// Routes register here and the dashboard changes the port here (through
	// the gateway, which proxies /v1/gateway/port to this server). The first
	// is a service with this boot's internal secret; the second is a person
	// with a token. Anything else on the box used to be able to re-route the
	// dashboard's API, or move its port, with a plain request to loopback.
	// Every write, and the guard's data, is ownerOnly: another account's token
	// reads the routes, the hosts and the ports, no more.
	v1Group.Use(echojwt.WithConfig(echojwt.Config{
		Skipper: func(c echo.Context) bool {
			return external.IsInternalRequest(c.RealIP(), c.Request().Header.Get(echo.HeaderAuthorization), m.management.State.GetRuntimePath())
		},
		ParseTokenFunc: func(c echo.Context, token string) (interface{}, error) {
			valid, claims, err := jwt.Validate(token, func() (*ecdsa.PublicKey, error) { return external.GetPublicKey(m.management.State.GetRuntimePath()) })
			if err != nil || !valid {
				return nil, echo.ErrUnauthorized
			}

			c.Request().Header.Set("user_id", strconv.Itoa(claims.ID))

			return claims, nil
		},
		TokenLookupFuncs: []echo_middleware.ValuesExtractor{
			func(c echo.Context) ([]string, error) {
				return []string{jwt.TokenFromAuthorization(c.Request().Header.Get(echo.HeaderAuthorization))}, nil
			},
		},
	}))
	{
		m.buildV1RouteGroup(v1Group)
	}
}

func (m *ManagementRoute) buildV1RouteGroup(v1Group *echo.Group) {
	v1GatewayGroup := v1Group.Group("/gateway")

	v1GatewayGroup.Use()
	{
		v1GatewayGroup.GET("/routes", func(ctx echo.Context) error {
			return ctx.JSON(http.StatusOK, m.management.GetRoutes())
		})

		v1GatewayGroup.POST("/routes",
			func(ctx echo.Context) error {
				var route *model.Route
				err := ctx.Bind(&route)
				if err != nil || route == nil {
					return ctx.JSON(http.StatusBadRequest, model.Result{
						Success: common_err.CLIENT_ERROR,
						Message: "a path and a target are required",
					})
				}

				// the gateway's own routes (its ports, the certificate and its key) go to the
				// gateway alone, whoever registers routes
				if route != nil && (route.Path == "/v1/gateway" || strings.HasPrefix(route.Path, "/v1/gateway/")) {
					return ctx.JSON(http.StatusForbidden, model.Result{
						Success: common_err.CLIENT_ERROR,
						Message: "/v1/gateway belongs to the gateway",
					})
				}

				// the gateway's own routes (its ports, the certificate and its key) go to the
				// gateway alone, whoever registers routes
				if route != nil && (route.Path == "/v1/gateway" || strings.HasPrefix(route.Path, "/v1/gateway/")) {
					return ctx.JSON(http.StatusForbidden, model.Result{
						Success: common_err.CLIENT_ERROR,
						Message: "/v1/gateway belongs to the gateway",
					})
				}

				if err := m.management.CreateRoute(route); err != nil {
					return ctx.JSON(http.StatusInternalServerError, model.Result{
						Success: common_err.SERVICE_ERROR,
						Message: err.Error(),
					})
				}

				return ctx.NoContent(http.StatusCreated)
			}, m.ownerOnly)

		// Hosts of shared apps: one name on the box's domain to one local target.
		v1GatewayGroup.GET("/hosts", func(ctx echo.Context) error {
			return ctx.JSON(http.StatusOK, m.management.GetHosts())
		})

		v1GatewayGroup.PUT("/hosts", func(ctx echo.Context) error {
			var host service.HostRoute

			if err := ctx.Bind(&host); err != nil {
				return ctx.JSON(http.StatusBadRequest, model.Result{
					Success: common_err.CLIENT_ERROR,
					Message: "a host and a target are required",
				})
			}

			if err := m.management.SetHost(host); err != nil {
				if errors.Is(err, service.ErrBadHost) || errors.Is(err, service.ErrBadTarget) {
					return ctx.JSON(http.StatusBadRequest, model.Result{
						Success: common_err.CLIENT_ERROR,
						Message: err.Error(),
					})
				}

				return ctx.JSON(http.StatusInternalServerError, model.Result{
					Success: common_err.SERVICE_ERROR,
					Message: err.Error(),
				})
			}

			return ctx.NoContent(http.StatusCreated)
		}, m.ownerOnly)

		v1GatewayGroup.DELETE("/hosts/:host", func(ctx echo.Context) error {
			if err := m.management.DeleteHost(ctx.Param("host")); err != nil {
				return ctx.JSON(http.StatusInternalServerError, model.Result{
					Success: common_err.SERVICE_ERROR,
					Message: err.Error(),
				})
			}

			return ctx.NoContent(http.StatusNoContent)
		}, m.ownerOnly)

		// Protection of the shared apps: the core pushes the whole config, atomically. Its
		// reads hold the visitors' addresses: the owner's too.
		v1GatewayGroup.GET("/guard", func(ctx echo.Context) error {
			if m.management.Guard == nil {
				return ctx.NoContent(http.StatusNotFound)
			}

			return ctx.JSON(http.StatusOK, m.management.Guard.Status())
		}, m.ownerOnly)

		v1GatewayGroup.PUT("/guard", func(ctx echo.Context) error {
			if m.management.Guard == nil {
				return ctx.NoContent(http.StatusNotFound)
			}

			var c guard.Config

			if err := ctx.Bind(&c); err != nil {
				return ctx.JSON(http.StatusBadRequest, model.Result{Success: common_err.CLIENT_ERROR, Message: "a guard config is required"})
			}

			if err := m.management.Guard.SetConfig(c); err != nil {
				if errors.Is(err, guard.ErrInvalid) {
					return ctx.JSON(http.StatusBadRequest, model.Result{Success: common_err.CLIENT_ERROR, Message: err.Error()})
				}

				return ctx.JSON(http.StatusInternalServerError, model.Result{Success: common_err.SERVICE_ERROR, Message: err.Error()})
			}

			return ctx.NoContent(http.StatusNoContent)
		}, m.ownerOnly)

		v1GatewayGroup.GET("/guard/events", func(ctx echo.Context) error {
			if m.management.Guard == nil {
				return ctx.NoContent(http.StatusNotFound)
			}

			limit, _ := strconv.Atoi(ctx.QueryParam("limit"))

			return ctx.JSON(http.StatusOK, m.management.Guard.Events(ctx.QueryParam("app"), ctx.QueryParam("reason"), limit))
		}, m.ownerOnly)

		v1GatewayGroup.GET("/guard/bans", func(ctx echo.Context) error {
			if m.management.Guard == nil {
				return ctx.NoContent(http.StatusNotFound)
			}

			return ctx.JSON(http.StatusOK, m.management.Guard.Bans())
		}, m.ownerOnly)

		v1GatewayGroup.DELETE("/guard/bans/:key", func(ctx echo.Context) error {
			if m.management.Guard == nil {
				return ctx.NoContent(http.StatusNotFound)
			}

			key := ctx.Param("key")
			if k, err := url.PathUnescape(key); err == nil { // the router may leave %2F escaped
				key = k
			}
			m.management.Guard.Unban(key)

			return ctx.NoContent(http.StatusNoContent)
		}, m.ownerOnly)

		v1GatewayGroup.GET("/port", func(ctx echo.Context) error {
			return ctx.JSON(http.StatusOK, model.Result{
				Success: common_err.SUCCESS,
				Message: common_err.GetMsg(common_err.SUCCESS),
				Data:    m.management.GetGatewayPort(),
			})
		})

		// The port of the HTTPS listener the gateway makes for itself: a number, or
		// "0" for none, which frees 443 for a proxy of one's own.
		v1GatewayGroup.GET("/httpsport", func(ctx echo.Context) error {
			return ctx.JSON(http.StatusOK, model.Result{
				Success: common_err.SUCCESS,
				Message: common_err.GetMsg(common_err.SUCCESS),
				Data:    m.management.GetHTTPSPort(),
			})
		})

		v1GatewayGroup.PUT("/httpsport", func(ctx echo.Context) error {
			var request *model.ChangePortRequest

			if err := ctx.Bind(&request); err != nil || request == nil {
				return ctx.JSON(http.StatusBadRequest, model.Result{
					Success: common_err.CLIENT_ERROR,
					Message: "a port is required",
				})
			}

			if err := m.management.SetHTTPSPort(request.Port); err != nil {
				return ctx.JSON(http.StatusBadRequest, model.Result{
					Success: common_err.CLIENT_ERROR,
					Message: err.Error(),
				})
			}

			return ctx.JSON(http.StatusOK, model.Result{
				Success: common_err.SUCCESS,
				Message: common_err.GetMsg(common_err.SUCCESS),
			})
		}, m.ownerOnly) // moving or stopping it moves or stops the owner's redirect

		// The owner's own certificate for the HTTPS port (CasaOS#176), and the redirect of browsers to it.
		v1GatewayGroup.GET("/certificate", m.getCertificate, m.ownerOnly)
		v1GatewayGroup.PUT("/certificate", m.putCertificate, m.ownerOnly, echo_middleware.BodyLimit("160K")) // two PEM texts of ImportMax, escaped
		v1GatewayGroup.DELETE("/certificate", m.deleteCertificate, m.ownerOnly)
		v1GatewayGroup.GET("/httpsredirect", m.getHTTPSRedirect, m.ownerOnly)
		v1GatewayGroup.PUT("/httpsredirect", m.putHTTPSRedirect, m.ownerOnly)

		// The owner's domains (CasaOS#294), pushed by the core, which keeps them and gets their certificates.
		// Not proxied from the public port: the dashboard asks the core.
		v1GatewayGroup.PUT("/domains", m.putDomains, m.ownerOnly, echo_middleware.BodyLimit("256K"))
		v1GatewayGroup.PUT("/domains/:host/challenges/:token", m.putChallenge, m.ownerOnly)
		v1GatewayGroup.DELETE("/domains/:host/challenges/:token", m.deleteChallenge, m.ownerOnly)
		v1GatewayGroup.PUT("/domains/:host/certificate", m.putDomainCertificate, m.ownerOnly, echo_middleware.BodyLimit("160K"))

		v1GatewayGroup.PUT("/port",
			func(ctx echo.Context) error {
				var request *model.ChangePortRequest

				if err := ctx.Bind(&request); err != nil || request == nil {
					return ctx.JSON(http.StatusBadRequest, model.Result{
						Success: common_err.CLIENT_ERROR,
						Message: "a port is required",
					})
				}

				if err := m.management.SetGatewayPort(request.Port); err != nil {
					return ctx.JSON(http.StatusInternalServerError, model.Result{
						Success: common_err.SERVICE_ERROR,
						Message: err.Error(),
					})
				}

				return ctx.JSON(http.StatusOK, model.Result{
					Success: common_err.SUCCESS,
					Message: common_err.GetMsg(common_err.SUCCESS),
				})
			}, m.ownerOnly)
	}
}

// ownerOnly lets through a service of this box (the group let it in with this boot's secret) and
// an account of role admin. The token holds only the account's id: user-service says its role.
func (m *ManagementRoute) ownerOnly(next echo.HandlerFunc) echo.HandlerFunc {
	return func(ctx echo.Context) error {
		runtimePath := m.management.State.GetRuntimePath()
		if external.IsInternalRequest(ctx.RealIP(), ctx.Request().Header.Get(echo.HeaderAuthorization), runtimePath) {
			return next(ctx)
		}

		claims, ok := ctx.Get("user").(*jwt.Claims)
		if !ok {
			return ctx.JSON(http.StatusUnauthorized, model.Result{Success: common_err.ERROR_AUTH_TOKEN, Message: common_err.GetMsg(common_err.ERROR_AUTH_TOKEN)})
		}

		role, gone, known := external.Account(runtimePath, strconv.Itoa(claims.ID))
		switch {
		case !known:
			return ctx.JSON(http.StatusServiceUnavailable, model.Result{Success: common_err.SERVICE_ERROR, Message: common_err.GetMsg(common_err.SERVICE_ERROR)})
		case gone:
			return ctx.JSON(http.StatusUnauthorized, model.Result{Success: common_err.ERROR_AUTH_TOKEN, Message: common_err.GetMsg(common_err.ERROR_AUTH_TOKEN)})
		case role != "admin":
			return ctx.JSON(http.StatusForbidden, model.Result{Success: common_err.INSUFFICIENT_PERMISSIONS, Message: common_err.GetMsg(common_err.INSUFFICIENT_PERMISSIONS)})
		}

		return next(ctx)
	}
}

const errTLSFromConfig = "the public port serves HTTPS with the certificate of gateway.ini (TLSCert, TLSKey): change it there"

// getCertificate is the imported certificate (names, issuer, end date, expired), or null. Never the key.
func (m *ManagementRoute) getCertificate(ctx echo.Context) error {
	info, err := common.ReadImport(m.management.TLSDir, time.Now())
	if err != nil {
		logger.Error("Failed to read the imported certificate", zap.Error(err))
		return ctx.JSON(http.StatusInternalServerError, model.Result{Success: common_err.SERVICE_ERROR, Message: "the imported certificate could not be read"})
	}

	return ctx.JSON(http.StatusOK, model.Result{Success: common_err.SUCCESS, Message: common_err.GetMsg(common_err.SUCCESS), Data: info})
}

// putCertificate imports a chain and its private key, both PEM, after checking them (ParseImport).
// The HTTPS port serves it from its next connection.
func (m *ManagementRoute) putCertificate(ctx echo.Context) error {
	var body struct {
		Certificate string `json:"certificate"`
		Key         string `json:"key"`
	}
	if err := ctx.Bind(&body); err != nil { // its text may quote the body: not sent back
		return ctx.JSON(http.StatusBadRequest, model.Result{Success: common_err.CLIENT_ERROR, Message: "a certificate and its private key are required, as PEM text"})
	}

	if m.management.TLSFromConfig {
		return ctx.JSON(http.StatusBadRequest, model.Result{Success: common_err.CLIENT_ERROR, Message: errTLSFromConfig})
	}

	m.certMu.Lock()
	defer m.certMu.Unlock()

	pair, info, err := common.ParseImport(body.Certificate, body.Key, time.Now())
	var refused common.ImportError
	if errors.As(err, &refused) {
		return ctx.JSON(http.StatusBadRequest, model.Result{Success: common_err.CLIENT_ERROR, Message: refused.Error()})
	}
	if err != nil {
		return ctx.JSON(http.StatusInternalServerError, model.Result{Success: common_err.SERVICE_ERROR, Message: "the certificate could not be checked"})
	}

	if err := common.SaveImport(m.management.TLSDir, pair); err != nil {
		logger.Error("Failed to save the imported certificate", zap.Error(err))
		return ctx.JSON(http.StatusInternalServerError, model.Result{Success: common_err.SERVICE_ERROR, Message: "the certificate could not be saved"})
	}

	logger.Info("A certificate was imported for the HTTPS port", zap.Strings("names", info.Names), zap.Time("not_after", info.NotAfter))

	return ctx.JSON(http.StatusOK, model.Result{Success: common_err.SUCCESS, Message: common_err.GetMsg(common_err.SUCCESS), Data: info})
}

// deleteCertificate goes back to the box's own certificate, and turns the redirect off with it.
func (m *ManagementRoute) deleteCertificate(ctx echo.Context) error {
	m.certMu.Lock()
	defer m.certMu.Unlock()

	if m.management.State.GetHTTPSRedirect() {
		if err := m.management.State.SetHTTPSRedirect(false); err != nil {
			return ctx.JSON(http.StatusInternalServerError, model.Result{Success: common_err.SERVICE_ERROR, Message: err.Error()})
		}
	}

	if err := common.RemoveImport(m.management.TLSDir); err != nil {
		logger.Error("Failed to remove the imported certificate", zap.Error(err))
		return ctx.JSON(http.StatusInternalServerError, model.Result{Success: common_err.SERVICE_ERROR, Message: "the certificate could not be removed"})
	}

	logger.Info("The imported certificate was removed: the HTTPS port serves the box's own")

	return ctx.JSON(http.StatusOK, model.Result{Success: common_err.SUCCESS, Message: common_err.GetMsg(common_err.SUCCESS)})
}

func (m *ManagementRoute) getHTTPSRedirect(ctx echo.Context) error {
	return ctx.JSON(http.StatusOK, model.Result{Success: common_err.SUCCESS, Message: common_err.GetMsg(common_err.SUCCESS), Data: m.management.State.GetHTTPSRedirect()})
}

// putHTTPSRedirect turns on or off the redirect of browsers from the plain port to HTTPS. Turning
// it on needs an imported certificate valid now and the HTTPS port served: the box's own
// certificate would send every browser to a warning.
func (m *ManagementRoute) putHTTPSRedirect(ctx echo.Context) error {
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err := ctx.Bind(&body); err != nil || body.Enabled == nil {
		return ctx.JSON(http.StatusBadRequest, model.Result{Success: common_err.CLIENT_ERROR, Message: "enabled is required, true or false"})
	}

	m.certMu.Lock() // the certificate checked here is still there when the redirect is on
	defer m.certMu.Unlock()

	if *body.Enabled {
		if m.management.TLSFromConfig {
			return ctx.JSON(http.StatusBadRequest, model.Result{Success: common_err.CLIENT_ERROR, Message: errTLSFromConfig})
		}
		if m.management.State.GetHTTPSServed() == "" || m.management.Picker == nil {
			return ctx.JSON(http.StatusBadRequest, model.Result{Success: common_err.CLIENT_ERROR, Message: "HTTPS is not served on a port of its own: turn the HTTPS port on first"})
		}
		info, err := common.ReadImport(m.management.TLSDir, time.Now())
		if err != nil || info == nil || info.Expired {
			return ctx.JSON(http.StatusBadRequest, model.Result{Success: common_err.CLIENT_ERROR, Message: "import a certificate valid now first: browsers do not trust the box's own"})
		}
	}

	if err := m.management.State.SetHTTPSRedirect(*body.Enabled); err != nil {
		return ctx.JSON(http.StatusInternalServerError, model.Result{Success: common_err.SERVICE_ERROR, Message: err.Error()})
	}

	return ctx.JSON(http.StatusOK, model.Result{Success: common_err.SUCCESS, Message: common_err.GetMsg(common_err.SUCCESS)})
}
