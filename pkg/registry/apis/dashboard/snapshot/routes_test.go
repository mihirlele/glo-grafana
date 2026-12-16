package snapshot

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"k8s.io/kube-openapi/pkg/common"

	dashv0 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/dashboardsnapshots"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
)

func snapshotRouteHandler(t *testing.T, svc dashboardsnapshots.Service, path string) http.HandlerFunc {
	t.Helper()
	options := dashv0.SnapshotSharingOptions{SnapshotsEnabled: true, ExternalEnabled: true}
	routes := GetRoutes(svc, options, acimpl.ProvideAccessControlTest(), map[string]common.OpenAPIDefinition{})
	for _, r := range routes.Namespace {
		if r.Path == path {
			return r.Handler
		}
	}
	t.Fatalf("route %q not registered", path)
	return nil
}

func snapshotRouteRequest(method, body string, permissions map[string][]string) *http.Request {
	u := &user.SignedInUser{
		UserID:      2,
		OrgID:       1,
		OrgRole:     org.RoleViewer,
		Permissions: map[int64]map[string][]string{1: permissions},
	}
	req := httptest.NewRequest(method, "/apis/dashboard.grafana.app/v0alpha1/namespaces/default/snapshots/x", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(identity.WithRequester(context.Background(), u))
	return mux.SetURLVars(req, map[string]string{"namespace": "default"})
}

// CVE-2026-33379: any signed in user, including a Viewer without snapshot permissions,
// could create (and externally publish) snapshots through the k8s custom route.
func TestSnapshotRoutes_Create_RequiresSnapshotsCreate(t *testing.T) {
	body := `{"dashboard":{"uid":"dash-1","title":"t"},"name":"s","external":true}`

	t.Run("denied without snapshots:create", func(t *testing.T) {
		svc := dashboardsnapshots.NewMockService(t) // no calls expected
		rec := httptest.NewRecorder()
		snapshotRouteHandler(t, svc, "snapshots/create")(rec, snapshotRouteRequest(http.MethodPost, body, map[string][]string{
			dashboards.ActionSnapshotsRead: {},
		}))
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Contains(t, rec.Body.String(), "access denied")
	})

	t.Run("allowed with snapshots:create", func(t *testing.T) {
		svc := dashboardsnapshots.NewMockService(t)
		// Reaching the service proves the RBAC check passed; stop the flow here.
		svc.On("ValidateDashboardExists", mock.Anything, int64(1), "dash-1").Return(dashboards.ErrDashboardNotFound).Once()
		rec := httptest.NewRecorder()
		snapshotRouteHandler(t, svc, "snapshots/create")(rec, snapshotRouteRequest(http.MethodPost, body, map[string][]string{
			dashboards.ActionSnapshotsCreate: {},
		}))
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "Dashboard not found")
	})
}

func TestSnapshotRoutes_NoUserInContext(t *testing.T) {
	for _, path := range []string{"snapshots/create", "snapshots/settings"} {
		t.Run(path, func(t *testing.T) {
			svc := dashboardsnapshots.NewMockService(t) // no calls expected
			req := httptest.NewRequest(http.MethodPost, "/apis/dashboard.grafana.app/v0alpha1/namespaces/default/"+path, bytes.NewBufferString(`{}`))
			req = mux.SetURLVars(req, map[string]string{"namespace": "default"})
			rec := httptest.NewRecorder()
			snapshotRouteHandler(t, svc, path)(rec, req)
			assert.GreaterOrEqual(t, rec.Code, http.StatusBadRequest)
			assert.NotContains(t, rec.Body.String(), "snapshotEnabled")
		})
	}
}

func TestSnapshotRoutes_Settings_RequiresSnapshotsRead(t *testing.T) {
	t.Run("denied without snapshots:read", func(t *testing.T) {
		rec := httptest.NewRecorder()
		snapshotRouteHandler(t, dashboardsnapshots.NewMockService(t), "snapshots/settings")(rec, snapshotRouteRequest(http.MethodGet, "", map[string][]string{
			dashboards.ActionSnapshotsCreate: {},
		}))
		assert.Equal(t, http.StatusForbidden, rec.Code)
	})

	t.Run("allowed with snapshots:read", func(t *testing.T) {
		rec := httptest.NewRecorder()
		snapshotRouteHandler(t, dashboardsnapshots.NewMockService(t), "snapshots/settings")(rec, snapshotRouteRequest(http.MethodGet, "", map[string][]string{
			dashboards.ActionSnapshotsRead: {},
		}))
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), `"snapshotEnabled": true`)
	})
}
