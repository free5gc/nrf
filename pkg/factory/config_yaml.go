package factory

import (
	"fmt"

	"github.com/free5gc/nrf/internal/logger"
)

// UnmarshalYAML accepts the former flat MongoDB keys for existing deployments.
// Marshaling always uses the canonical mongodb block declared in Configuration.
func (c *Configuration) UnmarshalYAML(unmarshal func(interface{}) error) error {
	type plain Configuration
	var raw struct {
		plain `yaml:",inline"`
		Name  *string `yaml:"MongoDBName"`
		Url   *string `yaml:"MongoDBUrl"`
	}
	if err := unmarshal(&raw); err != nil {
		return err
	}
	if raw.MongoDB != nil {
		if raw.Name != nil && raw.MongoDB.Name != *raw.Name {
			return fmt.Errorf("configuration.MongoDBName conflicts with configuration.mongodb.name")
		}
		if raw.Url != nil && raw.MongoDB.Url != *raw.Url {
			return fmt.Errorf("configuration.MongoDBUrl conflicts with configuration.mongodb.url")
		}
	} else if raw.Name != nil || raw.Url != nil {
		raw.MongoDB = &MongoDB{}
		if raw.Name != nil {
			raw.MongoDB.Name = *raw.Name
		}
		if raw.Url != nil {
			raw.MongoDB.Url = *raw.Url
		}
	}
	if raw.Name != nil {
		logger.CfgLog.Warn("configuration.MongoDBName is deprecated; use configuration.mongodb.name")
	}
	if raw.Url != nil {
		logger.CfgLog.Warn("configuration.MongoDBUrl is deprecated; use configuration.mongodb.url")
	}
	*c = Configuration(raw.plain)
	return nil
}
