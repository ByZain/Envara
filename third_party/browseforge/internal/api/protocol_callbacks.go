package api

import (
	"net/http"
	"strconv"

	"browseforge/internal/browser"
)

func (h *handler) listProtocolCallbacks(w http.ResponseWriter, r *http.Request) {
	after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
	events := []browser.ProtocolCallbackEvent{}
	if h.mgr != nil {
		if listed := h.mgr.ListProtocolCallbacks(after); len(listed) > 0 {
			events = listed
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"callbacks": events})
}
