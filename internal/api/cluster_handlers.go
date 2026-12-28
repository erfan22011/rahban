package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"sentinel/internal/cluster"
	"sentinel/internal/models"
	"sentinel/internal/security"
)

var (
	errClusterNodeNotFound      = errors.New("node not found")
	errRemovedNeedsEnroll       = errors.New("removed node requires re-enrollment")
	errUnsupportedClusterAction = errors.New("unsupported cluster node action")
)

type clusterNodeView struct {
	ID              string                     `json:"id"`
	Name            string                     `json:"name"`
	IP              string                     `json:"ip"`
	Role            models.ServerRole          `json:"role"`
	MembershipState models.NodeMembershipState `json:"membership_state"`
	NodeState       models.ClusterNodeState    `json:"node_state"`
	Maintenance     bool                       `json:"maintenance"`
	Isolated        bool                       `json:"isolated"`
	AutoHealEnabled bool                       `json:"auto_heal_enabled"`
	LastHeartbeat   time.Time                  `json:"last_heartbeat"`
	Eligibility     models.EligibilityResult   `json:"eligibility"`
}

func (s *Server) handleGetCluster(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	now := time.Now().UTC()
	cl := s.engine.Store.GetCluster()
	tuns := s.engine.Store.ListTunnels()
	srvs := s.engine.Store.ListServers()
	nodes := make([]clusterNodeView, 0, len(srvs))
	for _, srv := range srvs {
		mem := srv.MembershipState
		if mem == "" {
			mem = models.MembershipApproved
		}
		ns := cluster.SyncNodeState(srv, now, cluster.DefaultMaxHeartbeatAge)
		elig := cluster.EvaluateEligibility(srv, tuns, now, cluster.DefaultMaxHeartbeatAge)
		nodes = append(nodes, clusterNodeView{
			ID:              srv.ID,
			Name:            srv.Name,
			IP:              srv.IP,
			Role:            srv.Role,
			MembershipState: mem,
			NodeState:       ns,
			Maintenance:     srv.Maintenance,
			Isolated:        srv.Isolated,
			AutoHealEnabled: !srv.AutoHealDisabled,
			LastHeartbeat:   srv.LastHeartbeat,
			Eligibility:     elig,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"cluster": cl,
		"nodes":   nodes,
	})
}

func (s *Server) handleUpdateCluster(w http.ResponseWriter, r *http.Request, p security.Principal) {
	var in struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	cl := s.engine.Store.GetCluster()
	if strings.TrimSpace(in.Name) != "" {
		cl.Name = strings.TrimSpace(in.Name)
	}
	cl.Epoch++
	cl.Scope = "single_controller"
	cl.LeaseExpiresAt = time.Now().UTC().Add(5 * time.Minute)
	if err := s.engine.Store.SaveCluster(cl); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.engine.RecordAudit(p.Name, string(p.Role), "cluster_update", cl.ID, "ok", cl.Name, r.RemoteAddr)
	s.engine.RecordEvent(models.Event{
		Type:     models.EventClusterLeaderChanged,
		Severity: "info",
		Message:  "تنظیمات کلاستر به‌روزرسانی شد: " + cl.Name,
		Actor:    p.Name,
	})
	writeJSON(w, http.StatusOK, cl)
}

func (s *Server) handleClusterNodeAction(w http.ResponseWriter, r *http.Request, p security.Principal) {
	id := r.PathValue("id")
	action := r.PathValue("action")
	now := time.Now().UTC()
	var in struct {
		Enabled *bool `json:"enabled"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in)

	var nextNS models.ClusterNodeState
	var elig models.EligibilityResult
	var srvOut *models.Server
	var isPersistErr bool
	err := s.engine.WithOpLock(func() error {
		srv, ok := s.engine.Store.GetServer(id)
		if !ok {
			return errClusterNodeNotFound
		}
		prevNS := cluster.SyncNodeState(srv, now, cluster.DefaultMaxHeartbeatAge)
		switch action {
		case "approve":
			if srv.MembershipState == models.MembershipRemoved {
				return errRemovedNeedsEnroll
			}
			srv.MembershipState = models.MembershipApproved
			srv.Isolated = false
		case "maintenance":
			val := !srv.Maintenance
			if in.Enabled != nil {
				val = *in.Enabled
			}
			srv.Maintenance = val
		case "isolate":
			val := !srv.Isolated
			if in.Enabled != nil {
				val = *in.Enabled
			}
			srv.Isolated = val
		case "revoke":
			srv.MembershipState = models.MembershipRevoked
			srv.Isolated = true
		case "remove":
			srv.MembershipState = models.MembershipRemoved
			srv.Isolated = true
			srv.AutoHealDisabled = true
		default:
			return errUnsupportedClusterAction
		}
		nextNS = cluster.SyncNodeState(srv, now, cluster.DefaultMaxHeartbeatAge)
		if err := cluster.ValidateNodeTransition(prevNS, nextNS); err != nil {
			return err
		}
		if action == "revoke" || action == "remove" {
			reason := "cluster node revoked by " + p.Name
			cancelReason := "cancelled: node revoked by " + p.Name
			if action == "remove" {
				reason = "cluster node removed by " + p.Name
				cancelReason = "cancelled: node removed by " + p.Name
			}
			for _, c := range s.engine.Store.ListCertificates() {
				if c.ServerID == srv.ID && !c.Revoked {
					if s.engine.Store.RevokeCertificate(c.SerialNumber, reason) {
						s.engine.PKI.MarkRevoked(c.SerialNumber)
					}
				}
			}
			if _, err := s.engine.Store.CancelPendingCommandsForServerWithError(srv.ID, cancelReason); err != nil {
				isPersistErr = true
				return err
			}
		}
		srv.NodeState = nextNS
		srv.LastStateChange = now
		if err := s.engine.Store.UpsertServer(srv); err != nil {
			isPersistErr = true
			return err
		}
		tuns := s.engine.Store.ListTunnels()
		lbCfg := s.engine.LB.ComputeDistributionWithTunnels(s.engine.Store.GetLBConfig(), s.engine.Store.ListServers(), tuns)
		_ = s.engine.Store.SaveLBConfig(lbCfg)
		elig = cluster.EvaluateEligibility(srv, tuns, now, cluster.DefaultMaxHeartbeatAge)
		srvOut = srv
		return nil
	})
	if err != nil {
		switch err {
		case errClusterNodeNotFound:
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "node not found"})
		case errUnsupportedClusterAction:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		default:
			status := http.StatusConflict
			if isPersistErr {
				status = http.StatusInternalServerError
			}
			writeJSON(w, status, map[string]string{"error": err.Error()})
		}
		return
	}

	s.engine.RecordAudit(p.Name, string(p.Role), "cluster_node_"+action, srvOut.ID, "ok", string(nextNS), r.RemoteAddr)
	s.engine.RecordEvent(models.Event{
		Type:     models.EventClusterMembershipChanged,
		Severity: "info",
		ServerID: srvOut.ID,
		Message:  "عضویت نود " + srvOut.Name + " تغییر یافت: " + action + " (" + string(nextNS) + ")",
		Actor:    p.Name,
	})
	s.engine.BroadcastState()
	writeJSON(w, http.StatusOK, map[string]any{
		"server":      srvOut,
		"node_state":  nextNS,
		"eligibility": elig,
	})
}

func (s *Server) handleGetHealingStatus(w http.ResponseWriter, _ *http.Request, _ security.Principal) {
	st := s.engine.Store.GetSettings()
	writeJSON(w, http.StatusOK, map[string]any{
		"policy": st.Recovery,
		"stats":  s.engine.Healing.Stats(),
	})
}
