package factory

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v2"

	"github.com/free5gc/openapi/models"
)

func TestNewAndLegacyFullConfigValidation(t *testing.T) {
	raw, err := os.ReadFile("../../config/db.example.yaml")
	require.NoError(t, err)
	for _, legacy := range []bool{false, true} {
		var cfg Config
		require.NoError(t, yaml.Unmarshal(raw, &cfg))
		// Supply unrelated required settings only in this validation fixture.
		cfg.Info = &Info{Version: "1.0.2"}
		cfg.Logger = &Logger{Enable: true, Level: "info"}
		cfg.Configuration.Sbi = &Sbi{Scheme: "http", BindingIPv4: "127.0.0.10"}
		cfg.Configuration.DefaultPlmnId = models.PlmnId{Mcc: "208", Mnc: "93"}
		cfg.Configuration.ServiceNameList = []string{"nnrf-nfm", "nnrf-disc"}
		cfg.Configuration.Db.Postgresql = &PostgresqlConfig{}
		if legacy {
			cfg.Configuration.MongoDBName = cfg.Configuration.Db.Mongodb.Name
			cfg.Configuration.MongoDBUrl = cfg.Configuration.Db.Mongodb.Url
			cfg.Configuration.Db = nil
		}
		ok, validationErr := cfg.Validate()
		require.NoError(t, validationErr)
		require.True(t, ok)
	}
}

func TestDbConfigCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name string
		yaml string
		want string
		bad  bool
	}{
		{"legacy", "MongoDBName: legacy\nMongoDBUrl: mongodb://localhost:27017\n", "legacy", false},
		{"new", "db:\n  type: mongodb\n  mongodb:\n    name: modern\n    url: mongodb://localhost:27017\n", "modern", false},
		{"priority", "MongoDBName: old\nMongoDBUrl: invalid\n" +
			"db:\n  type: mongodb\n  mongodb:\n    name: new\n    url: mongodb://localhost:27017\n", "new", false},
		{"invalid new no fallback", "MongoDBName: old\nMongoDBUrl: mongodb://localhost:27017\n" +
			"db:\n  type: postgresql\n", "", true},
		{"missing block", "db:\n  type: mongodb\n", "", true},
		{"empty block", "db: {}\nMongoDBName: old\nMongoDBUrl: mongodb://localhost:27017\n", "", true},
		{"missing name", "db:\n  type: mongodb\n  mongodb:\n    url: mongodb://localhost:27017\n", "", true},
		{"bad URL", "db:\n  type: mongodb\n  mongodb:\n    name: test\n    url: invalid\n", "", true},
		{"absent", "{}", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cfg Configuration
			require.NoError(t, yaml.Unmarshal([]byte(tc.yaml), &cfg))
			resolved, err := cfg.ResolveDbConfig()
			if tc.bad {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, resolved.Mongodb.Name)
			require.Equal(t, "mongodb", resolved.Type)
		})
	}
}

func TestPostgresqlConfig(t *testing.T) {
	for _, tc := range []struct {
		name, block string
		bad         bool
	}{
		{"valid", "postgresql:\n    url: postgres://nrf:secret@localhost:5432/free5gc?sslmode=disable", false},
		{"long scheme", "postgresql:\n    url: postgresql://localhost/free5gc", false},
		{"missing block", "", true},
		{"missing URL", "postgresql: {}", true},
		{"wrong scheme", "postgresql:\n    url: mongodb://localhost/free5gc", true},
		{"missing database", "postgresql:\n    url: postgres://localhost/", true},
		{"missing host", "postgresql:\n    url: postgres:///free5gc", true},
		{"malformed", "postgresql:\n    url: postgres://local%ZZ/free5gc", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cfg Configuration
			require.NoError(t, yaml.Unmarshal([]byte("MongoDBName: old\nMongoDBUrl: mongodb://localhost:27017\n"+
				"db:\n  type: postgresql\n  "+tc.block+"\n"), &cfg))
			resolved, err := cfg.ResolveDbConfig()
			if tc.bad {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, "postgresql", resolved.Type)
			require.NotNil(t, resolved.Postgresql)
			// Exercise full recursive config validation, not only resolution.
			full := Config{Info: &Info{Version: "1.0.2"}, Logger: &Logger{Enable: true, Level: "info"}, Configuration: &cfg}
			cfg.Sbi = &Sbi{Scheme: "http", BindingIPv4: "127.0.0.10"}
			cfg.DefaultPlmnId = models.PlmnId{Mcc: "208", Mnc: "93"}
			cfg.ServiceNameList = []string{"nnrf-nfm", "nnrf-disc"}
			ok, err := full.Validate()
			require.NoError(t, err)
			require.True(t, ok)
		})
	}
}

func TestMongoDriverValidation(t *testing.T) {
	for _, uri := range []string{
		"mongodb://user:p^ss|word@localhost", "mongodb://a:27017,b",
		"mongodb://[::1]:27017,[::2]:27017", "mongodb://%2Ftmp%2Fmongodb-27017.sock",
	} {
		cfg := Configuration{MongoDBName: "legacy", MongoDBUrl: uri}
		_, err := cfg.ResolveDbConfig()
		require.NoError(t, err)
		cfg.Db = &DbConfig{Type: "mongodb", Mongodb: &MongodbConfig{Name: "test", Url: uri}, Postgresql: &PostgresqlConfig{}}
		_, err = cfg.ResolveDbConfig()
		require.NoError(t, err)
	}
	cfg := Configuration{MongoDBName: "legacy", MongoDBUrl: "mongodb://user:secret@localhost:99999"}
	_, err := cfg.ResolveDbConfig()
	require.Error(t, err)
	require.NotContains(t, err.Error(), "secret")
}
