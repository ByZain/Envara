package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"browseforge/internal/browser"
	"github.com/go-chi/chi/v5"
)

const sessionEgressTimeout = 12 * time.Second

func (h *handler) sessionLinkEgress(w http.ResponseWriter, r *http.Request) {
	var req struct {
		InstanceID  string `json:"instance_id"`
		RouteDigest string `json:"route_digest"`
	}
	decoder := json.NewDecoder(io.LimitReader(r.Body, 4097))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		writeError(w, 400, "LINK_EGRESS_INVALID", "invalid egress request")
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		writeError(w, 400, "LINK_EGRESS_INVALID", "request must contain one JSON object")
		return
	}
	if req.InstanceID == "" || req.RouteDigest == "" {
		writeError(w, 400, "LINK_EGRESS_INVALID", "invalid egress request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), sessionEgressTimeout)
	defer cancel()
	result, err := h.mgr.ProbeSessionEgress(ctx, chi.URLParam(r, "id"), req.InstanceID, req.RouteDigest)
	if err != nil {
		switch {
		case errors.Is(err, browser.ErrManagerClosing), errors.Is(err, browser.ErrSessionLinkChanged):
			writeError(w, 409, "LINK_BROWSER_CHANGED", "selected browser launch or route has changed")
		case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
			writeError(w, 504, "LINK_BROWSER_EGRESS_UNVERIFIED", "browser egress check timed out")
		default:
			writeError(w, 502, "LINK_BROWSER_EGRESS_UNVERIFIED", "browser egress could not be verified")
		}
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"data": result})
}
