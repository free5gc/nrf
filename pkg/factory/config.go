/*
 * NRF Configuration Factory
 */

package factory

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/asaskevich/govalidator"
	"github.com/google/uuid"

	"github.com/free5gc/nrf/internal/db/mongodb/validation"
	"github.com/free5gc/nrf/internal/logger"
	"github.com/free5gc/openapi/models"
)

const (
	NrfDefaultTLSKeyLogPath      = "./log/nrfsslkey.log"
	NrfDefaultCertPemPath        = "./cert/nrf.pem"
	NrfDefaultPrivateKeyPath     = "./cert/nrf.key"
	NrfDefaultRootCertPemPath    = "./cert/root.pem"
	NrfDefaultRootPrivateKeyPath = "./cert/root.key"
	NrfDefaultConfigPath         = "./config/nrfcfg.yaml"
	NrfDefaultNfInstanceIdEnvVar = "NRF_NF_INSTANCE_ID"
	NrfSbiDefaultIPv4            = "127.0.0.10"
	NrfSbiDefaultPort            = 8000
	NrfSbiDefaultScheme          = "https"
	NrfMetricsDefaultEnabled     = false
	NrfMetricsDefaultPort        = 9091
	NrfMetricsDefaultScheme      = "https"
	NrfMetricsDefaultNamespace   = "free5gc"
	NrfNfmResUriPrefix           = "/nnrf-nfm/v1"
	NrfDiscResUriPrefix          = "/nnrf-disc/v1"
	NrfBootstrappingPrefix       = "/bootstrapping"
)

// Heart-beat defaults (TS 29.510 clause 5.2.2.3.2), in seconds except the factor.
const (
	NrfDefaultHeartbeatTimer         = 10
	NrfDefaultHeartbeatSuspendFactor = 2
	NrfDefaultHeartbeatDropDelay     = 3600
)

type Config struct {
	Info          *Info          `yaml:"info" valid:"required"`
	Configuration *Configuration `yaml:"configuration" valid:"required"`
	Logger        *Logger        `yaml:"logger" valid:"required"`
	sync.RWMutex
}

func (c *Config) Validate() (bool, error) {
	govalidator.TagMap["scheme"] = func(str string) bool {
		return str == "https" || str == "http"
	}

	if configuration := c.Configuration; configuration != nil {
		if result, err := configuration.validate(); err != nil {
			return result, err
		}
	}

	result, err := govalidator.ValidateStruct(c)
	if err != nil {
		return result, appendInvalid(err)
	}
	// After the range checks, so an out-of-range timer is reported as such.
	if err := c.validateHeartbeatDropDelay(); err != nil {
		return false, err
	}
	return result, nil
}

// validateHeartbeatDropDelay rejects a dropDelay at or below the suspension deadline, which would
// deregister instances the moment they are suspended. govalidator.Errors is what ReadConfig expects.
func (c *Config) validateHeartbeatDropDelay() error {
	if !c.IsHeartbeatEnforced() {
		return nil
	}
	dropDelay := c.GetHeartbeatDropDelay()
	deadline := c.GetHeartbeatSuspendDeadline()
	if dropDelay > deadline {
		return nil
	}
	if hb := c.Configuration.Heartbeat; hb == nil || hb.DropDelay == 0 {
		return govalidator.Errors{fmt.Errorf("heartbeat dropDelay defaults to %ds, which does not exceed "+
			"the suspension deadline timer*suspendFactor (%ds): set dropDelay above it", dropDelay, deadline)}
	}
	return govalidator.Errors{fmt.Errorf(
		"heartbeat dropDelay (%ds) must exceed the suspension deadline timer*suspendFactor (%ds)",
		dropDelay, deadline)}
}

type Info struct {
	Version     string `yaml:"version,omitempty" valid:"required,in(1.0.2)"`
	Description string `yaml:"description,omitempty" valid:"type(string)"`
}

type DbConfig struct {
	Type       string            `yaml:"type" valid:"required,in(mongodb|postgresql)"`
	Mongodb    *MongodbConfig    `yaml:"mongodb,omitempty" valid:"-"`
	Postgresql *PostgresqlConfig `yaml:"postgresql,omitempty" valid:"-"`
}

// PostgresqlConfig uses a connection URL containing the database name and TLS settings.
type PostgresqlConfig struct {
	Url string `yaml:"url" valid:"required"`
}

func (c *PostgresqlConfig) Validate() error {
	if c == nil {
		return fmt.Errorf("db.postgresql is required for postgresql")
	}
	u, err := url.Parse(c.Url)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") ||
		u.Hostname() == "" || u.Path == "" || u.Path == "/" {
		return fmt.Errorf("db.postgresql.url must be a postgres:// or postgresql:// URL with a host and database")
	}
	return nil
}

type MongodbConfig struct {
	Name string `yaml:"name" valid:"type(string),required"`
	Url  string `yaml:"url" valid:"-"`
}

func (c *MongodbConfig) Validate() error {
	if c == nil {
		return fmt.Errorf("db.mongodb is required for mongodb")
	}
	if c.Name == "" {
		return fmt.Errorf("db.mongodb.name is required")
	}
	return validation.URI(c.Url)
}

type Configuration struct {
	Db              *DbConfig      `yaml:"db,omitempty" valid:"optional"`
	ReadIdleTimeout *time.Duration `yaml:"readIdleTimeout,omitempty" valid:"optional"`
	PingTimeout     *time.Duration `yaml:"pingTimeout,omitempty" valid:"optional"`
	IdleTimeout     *time.Duration `yaml:"idleTimeout,omitempty" valid:"optional"`
	NfInstanceId    string         `yaml:"nfInstanceId,omitempty" valid:"optional,uuidv4"`
	Sbi             *Sbi           `yaml:"sbi,omitempty" valid:"required"`
	Metrics         *Metrics       `yaml:"metrics,omitempty" valid:"optional"`
	MongoDBName     string         `yaml:"MongoDBName" valid:"optional"`
	MongoDBUrl      string         `yaml:"MongoDBUrl" valid:"optional"`
	Heartbeat       *Heartbeat     `yaml:"heartbeat,omitempty" valid:"optional"`
	DefaultPlmnId   models.PlmnId  `yaml:"DefaultPlmnId" valid:"required"`
	ServiceNameList []string       `yaml:"serviceNameList,omitempty" valid:"required"`
}

// Heartbeat configures the NF Heart-Beat procedure (TS 29.510 clause 5.2.2.3.2): an instance silent for
// Timer * SuspendFactor seconds is SUSPENDED, then deregistered DropDelay later. Enforce false stops both.
type Heartbeat struct {
	Enforce       *bool `yaml:"enforce,omitempty" valid:"optional"`
	Timer         int   `yaml:"timer,omitempty" valid:"optional,range(1|3600)"`
	SuspendFactor int   `yaml:"suspendFactor,omitempty" valid:"optional,range(2|10)"`
	DropDelay     int   `yaml:"dropDelay,omitempty" valid:"optional,range(60|604800)"`
}

type Logger struct {
	Enable       bool   `yaml:"enable" valid:"type(bool)"`
	Level        string `yaml:"level" valid:"required,in(trace|debug|info|warn|error|fatal|panic)"`
	ReportCaller bool   `yaml:"reportCaller" valid:"type(bool)"`
}

func (c *Configuration) validate() (bool, error) {
	if _, err := c.ResolveDbConfig(); err != nil {
		return false, govalidator.Errors{err}
	}
	// OAuth-enabled NRF identity is resolved during context initialization so
	// it can be recovered from an existing NRF certificate URI SAN.
	if c.NfInstanceId == "" && (c.Sbi == nil || !c.Sbi.OAuth) {
		c.NfInstanceId = uuid.New().String()
	}

	if sbi := c.Sbi; sbi != nil {
		if result, err := sbi.validate(); err != nil {
			return result, err
		}
	}

	if c.Metrics != nil {
		if _, err := c.Metrics.validate(); err != nil {
			return false, err
		}

		if c.Sbi != nil && c.Metrics.Port == c.Sbi.Port && c.Sbi.BindingIPv4 == c.Metrics.BindingIPv4 {
			var errs govalidator.Errors
			err := fmt.Errorf("sbi and metrics bindings IPv4: %s and port: %d cannot be the same, "+
				"please provide at least another port for the metrics", c.Sbi.BindingIPv4, c.Sbi.Port)
			errs = append(errs, err)
			return false, error(errs)
		}
	}

	defaultPlmnId := c.DefaultPlmnId
	if result := govalidator.StringMatches(defaultPlmnId.Mcc, "^[0-9]{3}$"); !result {
		err := errors.New("Invalid mcc: " + defaultPlmnId.Mcc + ", should be 3 digits string, digit: 0~9")
		return false, err
	}
	if result := govalidator.StringMatches(defaultPlmnId.Mnc, "^[0-9]{2,3}$"); !result {
		err := errors.New("Invalid mnc: " + defaultPlmnId.Mnc + ", should be 2 or 3 digits string, digit: 0~9")
		return false, err
	}

	for index, serviceName := range c.ServiceNameList {
		switch serviceName {
		case "nnrf-nfm":
		case "nnrf-disc":
		default:
			err := errors.New("Invalid serviceNameList[" + strconv.Itoa(index) + "]: " +
				serviceName + ", should be nnrf-nfm, nnrf-disc.")
			return false, err
		}
	}

	result, err := govalidator.ValidateStruct(c)
	return result, appendInvalid(err)
}

func (c *Config) GetNfInstanceId() string {
	c.RLock()
	defer c.RUnlock()

	var nfInstanceId string

	logger.CfgLog.Debugf("Fetching nfInstanceId from env var \"%s\"", NrfDefaultNfInstanceIdEnvVar)

	if nfInstanceId = os.Getenv(NrfDefaultNfInstanceIdEnvVar); nfInstanceId == "" {
		logger.CfgLog.Debugf("No value found for \"%s\" env, fallback on config nfInstanceId : %s",
			NrfDefaultNfInstanceIdEnvVar, c.Configuration.NfInstanceId)
		return c.Configuration.NfInstanceId
	}

	id, err := uuid.Parse(nfInstanceId)
	if err != nil || id.Version() != 4 {
		logger.CfgLog.Errorf("Env var \"%s\" is not a valid uuid, "+
			"fallback on configuration nfInstanceId : %s", NrfDefaultNfInstanceIdEnvVar, c.Configuration.NfInstanceId)
		return c.Configuration.NfInstanceId
	}

	logger.CfgLog.Debugf("nfInstanceId from %s : %s", NrfDefaultNfInstanceIdEnvVar, nfInstanceId)

	return nfInstanceId
}

type Sbi struct {
	Scheme       string `yaml:"scheme" valid:"scheme,required"`
	RegisterIPv4 string `yaml:"registerIPv4,omitempty" valid:"host,optional"`
	// IP that is serviced or registered at another NRF.
	// IPv6Addr  string `yaml:"ipv6Addr,omitempty"`
	BindingIPv4    string `yaml:"bindingIPv4,omitempty" valid:"host,required"` // IP used to run the server in the node.
	Port           int    `yaml:"port,omitempty" valid:"port,optional"`
	Cert           *Cert  `yaml:"cert,omitempty" valid:"optional"`
	RootCert       *Cert  `yaml:"rootcert,omitempty" valid:"optional"`
	NfCertBasePath string `yaml:"nfCertBasePath,omitempty" valid:"optional"`
	OAuth          bool   `yaml:"oauth,omitempty" valid:"optional"`
}

func (s *Sbi) validate() (bool, error) {
	result, err := govalidator.ValidateStruct(s)
	return result, appendInvalid(err)
}

type Metrics struct {
	Enable      bool   `yaml:"enable" valid:"optional"`
	Scheme      string `yaml:"scheme" valid:"required,scheme"`
	BindingIPv4 string `yaml:"bindingIPv4,omitempty" valid:"required,host"` // IP used to run the server in the node.
	Port        int    `yaml:"port,omitempty" valid:"optional,port"`
	Tls         *Cert  `yaml:"tls,omitempty" valid:"optional"`
	Namespace   string `yaml:"namespace" valid:"optional"`
}

// This function is the mirror of the SBI one, I decided not to factor the code as it could in the future diverge.
// And it will reduce the cognitive overload when reading the function by not hiding the logic elsewhere.
func (m *Metrics) validate() (bool, error) {
	var errs govalidator.Errors

	if tls := m.Tls; tls != nil {
		if _, err := tls.validate(); err != nil {
			errs = append(errs, err)
		}
	}

	if _, err := govalidator.ValidateStruct(m); err != nil {
		errs = append(errs, err)
	}

	if len(errs) > 0 {
		return false, error(errs)
	}
	return true, nil
}

type Cert struct {
	Verify bool   `yaml:"verify,omitempty" valid:"type(bool)"`
	Pem    string `yaml:"pem,omitempty" valid:"type(string),minstringlength(1),required"`
	Key    string `yaml:"key,omitempty" valid:"type(string),minstringlength(1),required"`
}

func (c *Cert) validate() (bool, error) {
	result, err := govalidator.ValidateStruct(c)
	return result, appendInvalid(err)
}

func appendInvalid(err error) error {
	var errs govalidator.Errors

	if err == nil {
		return nil
	}

	es := err.(govalidator.Errors).Errors()
	for _, e := range es {
		errs = append(errs, fmt.Errorf("invalid %w", e))
	}

	return error(errs)
}

func (c *Config) GetVersion() string {
	c.RLock()
	defer c.RUnlock()

	if c.Info.Version != "" {
		return c.Info.Version
	}
	return ""
}

func (c *Config) SetLogEnable(enable bool) {
	c.Lock()
	defer c.Unlock()

	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		c.Logger = &Logger{
			Enable: enable,
			Level:  "info",
		}
	} else {
		c.Logger.Enable = enable
	}
}

func (c *Config) SetLogLevel(level string) {
	c.Lock()
	defer c.Unlock()

	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		c.Logger = &Logger{
			Level: level,
		}
	} else {
		c.Logger.Level = level
	}
}

func (c *Config) SetLogReportCaller(reportCaller bool) {
	c.Lock()
	defer c.Unlock()

	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		c.Logger = &Logger{
			Level:        "info",
			ReportCaller: reportCaller,
		}
	} else {
		c.Logger.ReportCaller = reportCaller
	}
}

func (c *Config) GetLogEnable() bool {
	c.RLock()
	defer c.RUnlock()
	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		return false
	}
	return c.Logger.Enable
}

func (c *Config) GetLogLevel() string {
	c.RLock()
	defer c.RUnlock()
	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		return "info"
	}
	return c.Logger.Level
}

func (c *Config) GetLogReportCaller() bool {
	c.RLock()
	defer c.RUnlock()
	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		return false
	}
	return c.Logger.ReportCaller
}

func (c *Config) GetSbiScheme() string {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration != nil && c.Configuration.Sbi != nil && c.Configuration.Sbi.Scheme != "" {
		return c.Configuration.Sbi.Scheme
	}
	return NrfSbiDefaultScheme
}

func (c *Config) GetSbiPort() int {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration != nil && c.Configuration.Sbi != nil && c.Configuration.Sbi.Port != 0 {
		return c.Configuration.Sbi.Port
	}
	return NrfSbiDefaultPort
}

func (c *Config) GetSbiBindingIP() string {
	c.RLock()
	defer c.RUnlock()
	bindIP := "0.0.0.0"
	if c.Configuration == nil || c.Configuration.Sbi == nil {
		return bindIP
	}
	if c.Configuration.Sbi.BindingIPv4 != "" {
		if bindIP = os.Getenv(c.Configuration.Sbi.BindingIPv4); bindIP != "" {
			logger.CfgLog.Infof("Parsing ServerIPv4 [%s] from ENV Variable", bindIP)
		} else {
			bindIP = c.Configuration.Sbi.BindingIPv4
		}
	}
	return bindIP
}

func (c *Config) GetSbiBindingAddr() string {
	c.RLock()
	defer c.RUnlock()
	return c.GetSbiBindingIP() + ":" + strconv.Itoa(c.GetSbiPort())
}

func (c *Config) GetSbiRegisterIP() string {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration != nil && c.Configuration.Sbi != nil && c.Configuration.Sbi.RegisterIPv4 != "" {
		return c.Configuration.Sbi.RegisterIPv4
	}
	return NrfSbiDefaultIPv4
}

func (c *Config) GetSbiRegisterAddr() string {
	c.RLock()
	defer c.RUnlock()
	return c.GetSbiRegisterIP() + ":" + strconv.Itoa(c.GetSbiPort())
}

func (c *Config) GetSbiUri() string {
	c.RLock()
	defer c.RUnlock()
	return c.GetSbiScheme() + "://" + c.GetSbiRegisterAddr()
}

func (c *Config) GetOAuth() bool {
	c.RLock()
	defer c.RUnlock()
	return c.Configuration.Sbi.OAuth
}

func (c *Config) GetNrfCertPemPath() string {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration.Sbi.Cert != nil {
		return c.Configuration.Sbi.Cert.Pem
	}
	return NrfDefaultCertPemPath
}

func (c *Config) GetCertBasePath() string {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration != nil && c.Configuration.Sbi != nil && c.Configuration.Sbi.NfCertBasePath != "" {
		return c.Configuration.Sbi.NfCertBasePath
	}
	dir, _ := filepath.Split(c.GetNrfCertPemPath())
	return dir
}

func (c *Config) GetNrfPrivKeyPath() string {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration.Sbi.Cert != nil {
		return c.Configuration.Sbi.Cert.Key
	}
	return NrfDefaultPrivateKeyPath
}

func (c *Config) GetRootCertPemPath() string {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration.Sbi.RootCert != nil {
		return c.Configuration.Sbi.RootCert.Pem
	}
	return NrfDefaultRootCertPemPath
}

func (c *Config) GetRootPrivKeyPath() string {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration.Sbi.RootCert != nil {
		return c.Configuration.Sbi.RootCert.Key
	}
	return NrfDefaultRootPrivateKeyPath
}

func (c *Config) AreMetricsEnabled() bool {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration != nil && c.Configuration.Metrics != nil {
		return c.Configuration.Metrics.Enable
	}
	return NrfMetricsDefaultEnabled
}

func (c *Config) GetMetricsScheme() string {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration != nil && c.Configuration.Metrics != nil && c.Configuration.Metrics.Scheme != "" {
		return c.Configuration.Metrics.Scheme
	}
	return NrfMetricsDefaultScheme
}

func (c *Config) GetMetricsPort() int {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration != nil && c.Configuration.Metrics != nil && c.Configuration.Metrics.Port != 0 {
		return c.Configuration.Metrics.Port
	}
	return NrfMetricsDefaultPort
}

func (c *Config) GetMetricsBindingIP() string {
	c.RLock()
	defer c.RUnlock()
	bindIP := "0.0.0.0"

	if c.Configuration == nil || c.Configuration.Metrics == nil {
		return bindIP
	}

	if c.Configuration.Metrics.BindingIPv4 != "" {
		if bindIP = os.Getenv(c.Configuration.Metrics.BindingIPv4); bindIP != "" {
			logger.CfgLog.Infof("Parsing ServerIPv4 [%s] from ENV Variable", bindIP)
		} else {
			bindIP = c.Configuration.Metrics.BindingIPv4
		}
	}
	return bindIP
}

func (c *Config) GetMetricsBindingAddr() string {
	c.RLock()
	defer c.RUnlock()
	return c.GetMetricsBindingIP() + ":" + strconv.Itoa(c.GetMetricsPort())
}

func (c *Config) GetMetricsCertPemPath() string {
	// We can see if there is a benefit to factor this tls key/pem with the sbi ones
	c.RLock()
	defer c.RUnlock()

	if c.Configuration.Metrics != nil && c.Configuration.Metrics.Tls != nil {
		return c.Configuration.Metrics.Tls.Pem
	}
	return ""
}

func (c *Config) GetMetricsCertKeyPath() string {
	c.RLock()
	defer c.RUnlock()

	if c.Configuration.Metrics != nil && c.Configuration.Metrics.Tls != nil {
		return c.Configuration.Metrics.Tls.Key
	}
	return ""
}

func (c *Config) GetMetricsNamespace() string {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration.Metrics != nil && c.Configuration.Metrics.Namespace != "" {
		return c.Configuration.Metrics.Namespace
	}
	return NrfMetricsDefaultNamespace
}

func (c *Config) GetServiceNameList() []string {
	c.RLock()
	defer c.RUnlock()
	return c.Configuration.ServiceNameList
}

// GetIdleTimeout returns the HTTP server idle timeout. Omitted values preserve
// the previous 1ms timeout; an explicit zero disables the timeout.
func (c *Config) GetIdleTimeout() time.Duration {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration == nil || c.Configuration.IdleTimeout == nil {
		return time.Millisecond
	}
	return *c.Configuration.IdleTimeout
}

// GetReadIdleTimeout returns the HTTP/2 client health-check timeout.
func (c *Config) GetReadIdleTimeout() time.Duration {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration == nil || c.Configuration.ReadIdleTimeout == nil {
		return time.Second
	}
	return *c.Configuration.ReadIdleTimeout
}

// GetPingTimeout returns the HTTP/2 client health-check timeout.
func (c *Config) GetPingTimeout() time.Duration {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration == nil || c.Configuration.PingTimeout == nil {
		return 2 * time.Second
	}
	return *c.Configuration.PingTimeout
}

// IsHeartbeatEnforced reports whether the NRF suspends and drops silent instances. Defaults to true.
func (c *Config) IsHeartbeatEnforced() bool {
	c.RLock()
	defer c.RUnlock()
	if hb := c.Configuration.Heartbeat; hb != nil && hb.Enforce != nil {
		return *hb.Enforce
	}
	return true
}

// GetHeartbeatTimer returns the heart-beat interval in seconds the NRF assigns to every NF, whatever it
// proposes (TS 29.510 clause 5.2.2.3.2).
func (c *Config) GetHeartbeatTimer() int {
	c.RLock()
	defer c.RUnlock()
	if hb := c.Configuration.Heartbeat; hb != nil && hb.Timer > 0 {
		return hb.Timer
	}
	return NrfDefaultHeartbeatTimer
}

// GetHeartbeatSuspendFactor returns how many intervals may be missed before an instance is SUSPENDED.
// range(2|10) keeps the deadline longer than the interval, as TS 29.510 clause 5.2.2.3.2 requires.
func (c *Config) GetHeartbeatSuspendFactor() int {
	c.RLock()
	defer c.RUnlock()
	if hb := c.Configuration.Heartbeat; hb != nil && hb.SuspendFactor > 0 {
		return hb.SuspendFactor
	}
	return NrfDefaultHeartbeatSuspendFactor
}

// GetHeartbeatSuspendDeadline returns how long, in seconds, an instance may stay silent before
// it is SUSPENDED.
func (c *Config) GetHeartbeatSuspendDeadline() int {
	return c.GetHeartbeatTimer() * c.GetHeartbeatSuspendFactor()
}

// GetHeartbeatDropDelay returns how long, in seconds, an instance may stay SUSPENDED before it is
// deregistered. Validate keeps it above the suspension deadline.
func (c *Config) GetHeartbeatDropDelay() int {
	c.RLock()
	defer c.RUnlock()
	if hb := c.Configuration.Heartbeat; hb != nil && hb.DropDelay > 0 {
		return hb.DropDelay
	}
	return NrfDefaultHeartbeatDropDelay
}

// GetTLSVerify controls outgoing SBI server certificate verification.
// Configuration is read before traffic starts; omitted verify retains false.
func (c *Config) GetTLSVerify() bool {
	if c == nil {
		return false
	}
	c.RLock()
	defer c.RUnlock()
	return c.Configuration != nil && c.Configuration.Sbi != nil &&
		c.Configuration.Sbi.Cert != nil && c.Configuration.Sbi.Cert.Verify
}

// ResolveDbConfig validates the new block, or falls back only when it is absent.
func (c *Configuration) ResolveDbConfig() (*DbConfig, error) {
	cfg := c.Db
	if cfg == nil {
		cfg = &DbConfig{Type: "mongodb", Mongodb: &MongodbConfig{Name: c.MongoDBName, Url: c.MongoDBUrl}}
	}
	switch cfg.Type {
	case "postgresql":
		if err := cfg.Postgresql.Validate(); err != nil {
			return nil, err
		}
		return cfg, nil
	case "mongodb":
	default:
		return nil, fmt.Errorf("unsupported db type %q", cfg.Type)
	}
	if err := cfg.Mongodb.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}
