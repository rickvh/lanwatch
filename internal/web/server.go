// Package web serves the LanWatch JSON API and embedded user interface.
package web

import (
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"embed"

	"lanwatch/internal/config"
	"lanwatch/internal/netinfo"
	"lanwatch/internal/scan"
	"lanwatch/internal/store"
)

//go:embed static
var staticFS embed.FS

const maxDescription = 100

type server struct {
	sc *scan.Scanner
	st *store.Store
}

// Handler returns the HTTP handler for the API and the UI.
func Handler(sc *scan.Scanner, st *store.Store) http.Handler {
	s := &server{sc: sc, st: st}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/state", s.state)
	mux.HandleFunc("PUT /api/settings", s.putSettings)
	mux.HandleFunc("PUT /api/interfaces/{name}/description", s.putInterfaceDescription)
	mux.HandleFunc("PUT /api/devices/{mac}/description", s.putDeviceDescription)
	sub, _ := fs.Sub(staticFS, "static")
	mux.Handle("/", http.FileServerFS(sub))
	return mux
}

type ifaceJSON struct {
	Name        string `json:"name"`
	Subnet      string `json:"subnet"`
	Description string `json:"description"`
}

type stateJSON struct {
	Settings struct {
		Interval  int      `json:"interval"`
		Ports     string   `json:"ports"`
		Interface string   `json:"interface"`
		Method    string   `json:"method"`
		Exclude   []string `json:"exclude"`
	} `json:"settings"`
	Summary              netinfo.Summary    `json:"summary"`
	Interfaces           []ifaceJSON        `json:"interfaces"`
	InterfaceDescription string             `json:"interfaceDescription"`
	Scanning             bool               `json:"scanning"`
	LastScan             *time.Time         `json:"lastScan"`
	NextScan             *time.Time         `json:"nextScan"`
	ServerTime           time.Time          `json:"serverTime"`
	Error                string             `json:"error"`
	Devices              []store.DeviceView `json:"devices"`
}

func (s *server) state(w http.ResponseWriter, r *http.Request) {
	st := s.sc.State()
	var out stateJSON
	out.Settings.Interval = st.Settings.Interval
	out.Settings.Ports = config.FormatPorts(st.Settings.Ports)
	out.Settings.Interface = st.Settings.Interface
	out.Settings.Method = st.Settings.Method
	out.Settings.Exclude = st.Settings.Exclude
	if out.Settings.Exclude == nil {
		out.Settings.Exclude = []string{}
	}
	out.Summary = st.Summary
	out.Scanning = st.Scanning
	out.Error = st.Err
	out.ServerTime = time.Now()
	out.InterfaceDescription = s.st.InterfaceDescription(st.Settings.Interface)
	out.Devices = s.st.Devices(st.Settings.Interface)
	if t := s.st.LastScan(st.Settings.Interface); !t.IsZero() {
		out.LastScan = &t
	}
	if !st.NextScan.IsZero() {
		out.NextScan = &st.NextScan
	}
	out.Interfaces = []ifaceJSON{}
	if list, err := netinfo.ListInterfaces(); err == nil {
		for _, i := range list {
			out.Interfaces = append(out.Interfaces, ifaceJSON{
				Name: i.Name, Subnet: i.Net.String(), Description: s.st.InterfaceDescription(i.Name),
			})
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) putSettings(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Interval  int      `json:"interval"`
		Ports     string   `json:"ports"`
		Interface string   `json:"interface"`
		Method    string   `json:"method"`
		Exclude   []string `json:"exclude"`
	}
	if !decode(w, r, &in) {
		return
	}
	ports, err := config.ParsePorts([]string{in.Ports})
	if err != nil {
		httpError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.sc.Apply(scan.Settings{Interval: in.Interval, Ports: ports, Interface: in.Interface, Method: in.Method, Exclude: in.Exclude}); err != nil {
		httpError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) putInterfaceDescription(w http.ResponseWriter, r *http.Request) {
	desc, ok := descriptionBody(w, r)
	if !ok {
		return
	}
	s.st.SetInterfaceDescription(r.PathValue("name"), desc)
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) putDeviceDescription(w http.ResponseWriter, r *http.Request) {
	hw, err := net.ParseMAC(r.PathValue("mac"))
	if err != nil {
		httpError(w, http.StatusBadRequest, "invalid MAC address")
		return
	}
	desc, ok := descriptionBody(w, r)
	if !ok {
		return
	}
	s.st.SetDeviceDescription(hw.String(), desc)
	w.WriteHeader(http.StatusNoContent)
}

func descriptionBody(w http.ResponseWriter, r *http.Request) (string, bool) {
	var in struct {
		Description string `json:"description"`
	}
	if !decode(w, r, &in) {
		return "", false
	}
	d := strings.TrimSpace(in.Description)
	if utf8.RuneCountInString(d) > maxDescription {
		httpError(w, http.StatusBadRequest, "description is too long")
		return "", false
	}
	return d, true
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		httpError(w, http.StatusBadRequest, "invalid request body")
		return false
	}
	return true
}

func httpError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
