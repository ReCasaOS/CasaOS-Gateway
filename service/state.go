package service

import (
	"sync"
	"sync/atomic"
)

type State struct {
	gatewayPort         string
	onGatewayPortChange []func(string) error

	httpsPort         string
	httpsPortMu       sync.Mutex // one change at a time: the port served is the port saved
	onHTTPSPortChange []func(string) error

	// read by every plain request (the redirect to HTTPS), written by the management API
	httpsRedirect         atomic.Bool
	httpsRedirectMu       sync.Mutex // one change at a time: what is saved is what is served
	onHTTPSRedirectChange []func(bool) error
	httpsServed           atomic.Value // string: the port HTTPS listens on now, "" for none

	runtimePath string
	wwwPath     string
}

func NewState() *State {
	return &State{
		gatewayPort:         "",
		onGatewayPortChange: make([]func(string) error, 0),

		runtimePath: "",
		wwwPath:     "",
	}
}

func (c *State) SetGatewayPort(port string) (err error) {
	defer func() {
		if err == nil {
			c.gatewayPort = port
		}
	}()
	return c.notifyOnGatewayPortChange(port)
}

func (c *State) GetGatewayPort() string {
	return c.gatewayPort
}

func (c *State) SetHTTPSPort(port string) (err error) {
	c.httpsPortMu.Lock()
	defer c.httpsPortMu.Unlock()

	for i := len(c.onHTTPSPortChange) - 1; i >= 0; i-- {
		if err := c.onHTTPSPortChange[i](port); err != nil {
			return err
		}
	}

	c.httpsPort = port

	return nil
}

func (c *State) GetHTTPSPort() string {
	return c.httpsPort
}

// SetHTTPSRedirect turns the redirect of browsers to HTTPS on or off, once every func registered
// with OnHTTPSRedirectChange has taken it.
func (c *State) SetHTTPSRedirect(on bool) error {
	c.httpsRedirectMu.Lock()
	defer c.httpsRedirectMu.Unlock()

	for i := len(c.onHTTPSRedirectChange) - 1; i >= 0; i-- {
		if err := c.onHTTPSRedirectChange[i](on); err != nil {
			return err
		}
	}

	c.httpsRedirect.Store(on)

	return nil
}

func (c *State) GetHTTPSRedirect() bool {
	return c.httpsRedirect.Load()
}

func (c *State) OnHTTPSRedirectChange(f func(bool) error) {
	c.onHTTPSRedirectChange = append(c.onHTTPSRedirectChange, f)
}

// SetHTTPSServed records the port the HTTPS listener serves now, "" when there is none.
func (c *State) SetHTTPSServed(port string) {
	c.httpsServed.Store(port)
}

func (c *State) GetHTTPSServed() string {
	port, _ := c.httpsServed.Load().(string)

	return port
}

// Same as OnGatewayPortChange, for the HTTPS port: the first func registered is the last to run.
func (c *State) OnHTTPSPortChange(f func(string) error) {
	c.onHTTPSPortChange = append(c.onHTTPSPortChange, f)
}

// Add func `f` to the stack. The stack of funcs will be called, in reverse order, when there is request to change the port.
func (c *State) OnGatewayPortChange(f func(string) error) {
	c.onGatewayPortChange = append(c.onGatewayPortChange, f)
}

func (c *State) notifyOnGatewayPortChange(port string) error {
	for i := len(c.onGatewayPortChange) - 1; i >= 0; i-- {
		if err := c.onGatewayPortChange[i](port); err != nil {
			return err
		}
	}

	return nil
}

func (c *State) SetRuntimePath(path string) error {
	c.runtimePath = path
	return nil
}

func (c *State) GetRuntimePath() string {
	return c.runtimePath
}

func (c *State) SetWWWPath(path string) error {
	c.wwwPath = path
	return nil
}

func (c *State) GetWWWPath() string {
	return c.wwwPath
}
