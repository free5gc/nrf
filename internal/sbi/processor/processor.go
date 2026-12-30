package processor

import (
	"sync"

	"github.com/free5gc/nrf/internal/sbi/consumer"
	"github.com/free5gc/nrf/pkg/app"
)

type ProcessorNrf interface {
	app.App
	Consumer() *consumer.Consumer
}

type Processor struct {
	ProcessorNrf

	pendingDrops sync.Map // NF instance ID -> completion channel for the sweep notification
}

func NewProcessor(nrf ProcessorNrf) (*Processor, error) {
	p := &Processor{
		ProcessorNrf: nrf,
	}
	return p, nil
}
