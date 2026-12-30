package processor

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHeartbeatRecheckErrorPolicies(t *testing.T) {
	ctx := context.Background()
	t.Run("failed suspension read still notifies", func(t *testing.T) {
		p, store := dbTestProcessor(t)
		store.EXPECT().IsNfProfileSuspended(ctx, "id").Return(false, errors.New("offline"))
		require.True(t, p.stillSuspended(ctx, "id"))
	})
	t.Run("failed existence read does not suppress deregistration", func(t *testing.T) {
		p, store := dbTestProcessor(t)
		store.EXPECT().NfProfileExists(ctx, "id").Return(false, errors.New("offline"))
		require.False(t, p.registeredAgain(ctx, "id"))
	})
	t.Run("concurrent re-registration suppresses stale deregistration", func(t *testing.T) {
		p, store := dbTestProcessor(t)
		store.EXPECT().NfProfileExists(ctx, "id").Return(true, nil)
		require.True(t, p.registeredAgain(ctx, "id"))
	})
}
