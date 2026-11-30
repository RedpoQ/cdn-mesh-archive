package httpserver

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"cdnmesh/internal/controller"
	"cdnmesh/internal/ingest"
	"cdnmesh/internal/model"
	"cdnmesh/internal/projection"
)

type Server struct {
	App *controller.App
}

func New(app *controller.App) *Server {
	return &Server{App: app}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case r.Method == http.MethodGet && path == "/healthz":
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "at": time.Now().UTC()})
	case r.Method == http.MethodGet && path == "/status":
		if !controller.TokenEqual(bearer(r), s.App.StatusToken) {
			writeError(w, http.StatusUnauthorized, "invalid status token")
			return
		}
		status, err := s.App.Status(bearer(r))
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, status)
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/sub/"):
		parts := strings.Split(strings.Trim(path, "/"), "/")
		if len(parts) != 4 {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		content, meta, err := s.App.Subscription(parts[1], parts[2], parts[3])
		if err != nil {
			writeError(w, http.StatusUnauthorized, "invalid subscription")
			return
		}
		setSubscriptionHeaders(w, meta)
		if r.Header.Get("If-None-Match") == `"`+meta.ContentHash+`"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(content)
	case r.Method == http.MethodPost && path == "/measurements":
		var measurement model.Measurement
		if err := decode(r, &measurement); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if !s.App.AuthorizeUpload(measurement.NetworkID, bearer(r)) {
			writeError(w, http.StatusUnauthorized, "invalid upload token")
			return
		}
		result, err := s.App.Measurement(measurement)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, ingest.ErrRateLimit) {
				status = http.StatusTooManyRequests
			} else if errors.Is(err, ingest.ErrReplay) {
				status = http.StatusConflict
			}
			writeError(w, status, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, result)
	case r.Method == http.MethodPost && path == "/quality":
		var quality model.QualityResult
		if err := decode(r, &quality); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if !s.App.AuthorizeProbe(quality.NetworkID, bearer(r)) {
			writeError(w, http.StatusUnauthorized, "invalid probe token")
			return
		}
		result, err := s.App.Quality(quality)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, ingest.ErrRateLimit) {
				status = http.StatusTooManyRequests
			} else if errors.Is(err, ingest.ErrReplay) {
				status = http.StatusConflict
			}
			writeError(w, status, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, result)
	case r.Method == http.MethodPost && path == "/admin/resume":
		if !controller.TokenEqual(bearer(r), s.App.AdminToken) {
			writeError(w, http.StatusUnauthorized, "invalid admin token")
			return
		}
		var body struct {
			NetworkID string `json:"network_id"`
			VPSID     string `json:"vps_id"`
		}
		if err := decode(r, &body); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.App.Resume(bearer(r), body.NetworkID, body.VPSID); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"resumed": true})
	case r.Method == http.MethodPost && path == "/admin/republish":
		if !controller.TokenEqual(bearer(r), s.App.AdminToken) {
			writeError(w, http.StatusUnauthorized, "invalid admin token")
			return
		}
		var body struct {
			NetworkID string `json:"network_id"`
			VPSID     string `json:"vps_id"`
		}
		if err := decode(r, &body); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		meta, err := s.App.Republish(bearer(r), body.NetworkID, body.VPSID)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, meta)
	case r.Method == http.MethodPost && path == "/admin/pause":
		if !controller.TokenEqual(bearer(r), s.App.AdminToken) {
			writeError(w, http.StatusUnauthorized, "invalid admin token")
			return
		}
		var body struct {
			NetworkID string `json:"network_id"`
			VPSID     string `json:"vps_id"`
		}
		if err := decode(r, &body); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.App.Pause(bearer(r), body.NetworkID, body.VPSID); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"paused": true})
	case r.Method == http.MethodPost && path == "/admin/pin":
		if !controller.TokenEqual(bearer(r), s.App.AdminToken) {
			writeError(w, http.StatusUnauthorized, "invalid admin token")
			return
		}
		var body struct {
			NetworkID string `json:"network_id"`
			VPSID     string `json:"vps_id"`
			IP        string `json:"ip"`
		}
		if err := decode(r, &body); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		meta, err := s.App.Pin(bearer(r), body.NetworkID, body.VPSID, body.IP)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, meta)
	case r.Method == http.MethodPost && path == "/admin/rollback":
		if !controller.TokenEqual(bearer(r), s.App.AdminToken) {
			writeError(w, http.StatusUnauthorized, "invalid admin token")
			return
		}
		var body struct {
			NetworkID string `json:"network_id"`
			VPSID     string `json:"vps_id"`
			Version   int    `json:"version"`
		}
		if err := decode(r, &body); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		meta, err := s.App.Rollback(bearer(r), body.NetworkID, body.VPSID, body.Version)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, projection.ErrNotFound) {
				status = http.StatusNotFound
			}
			writeError(w, status, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, meta)
	default:
		writeError(w, http.StatusNotFound, "not found")
	}
}

func setSubscriptionHeaders(w http.ResponseWriter, meta model.SubscriptionMeta) {
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("ETag", `"`+meta.ContentHash+`"`)
	w.Header().Set("X-Subscription-Version", strconv.Itoa(meta.Version))
	w.Header().Set("X-Preferred-IP", meta.PreferredIP)
	w.Header().Set("Profile-Update-Interval", "6")
}

func bearer(r *http.Request) string {
	value := r.Header.Get("Authorization")
	if strings.HasPrefix(strings.ToLower(value), "bearer ") {
		return value[7:]
	}
	return ""
}

func decode(r *http.Request, target any) error {
	decoder := json.NewDecoder(io.LimitReader(r.Body, 65536))
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return errors.New("multiple JSON values")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
