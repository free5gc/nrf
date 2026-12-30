package sbi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestNFManagementContext(t *testing.T) {
	type requestKey struct{}
	s := &Server{}
	writes := 0
	for _, route := range append(s.getNfRegisterRoute(), s.getNfManagementRoute()...) {
		if route.Method != http.MethodGet {
			writes++
		}
		t.Run(route.Name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.WithValue(t.Context(), requestKey{}, "trace"))
			defer cancel()
			r := gin.New()
			var handled context.Context
			r.Handle(route.Method, route.Pattern, nfManagementContext, func(c *gin.Context) {
				handled = c.Request.Context()
				require.Equal(t, "trace", handled.Value(requestKey{}))
				cancel()
				if route.Method == http.MethodGet {
					require.ErrorIs(t, handled.Err(), context.Canceled)
					return
				}
				require.NoError(t, handled.Err())
				deadline, ok := handled.Deadline()
				require.True(t, ok)
				require.WithinDuration(t, time.Now().Add(30*time.Second), deadline, time.Second)
			})
			path := strings.NewReplacer(":nfInstanceID", "nf", ":subscriptionID", "sub").Replace(route.Pattern)
			r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, route.Method, path, nil))
			require.NotNil(t, handled)
			require.ErrorIs(t, handled.Err(), context.Canceled)
		})
	}
	require.Equal(t, 6, writes)
}
