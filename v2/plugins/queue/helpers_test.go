package queue

import (
	"github.com/oarkflow/velocity/v2/api"
)

func EnqueueOpts(tenant string, priority int) api.QueueEnqueueOptions {
	return api.QueueEnqueueOptions{Tenant: tenant, Priority: priority}
}
func errEmpty() error { return api.ErrQueueEmpty }
