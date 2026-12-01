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
