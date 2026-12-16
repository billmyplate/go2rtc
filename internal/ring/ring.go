package ring

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"

	"github.com/AlexxIT/go2rtc/internal/api"
	"github.com/AlexxIT/go2rtc/internal/streams"
	"github.com/AlexxIT/go2rtc/pkg/core"
	"github.com/AlexxIT/go2rtc/pkg/ring"
)

func Init() {
	streams.HandleFunc("ring", func(source string) (core.Producer, error) {
		return ring.Dial(source)
	})

	api.HandleFunc("api/ring", apiRing)
	api.HandleFunc("api/ring/account", apiRingAccount)
}

type ringAccountRequest struct {
	RefreshToken string `json:"refreshToken"`
	CallbackURL  string `json:"callbackUrl"`
}

func apiRingAccount(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var body ringAccountRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := decoder.Decode(&body); err != nil {
		http.Error(w, "invalid body", http.StatusBadRequest)
		return
	}
	if body.RefreshToken == "" || body.CallbackURL == "" {
		http.Error(w, "refreshToken and callbackUrl are required", http.StatusBadRequest)
		return
	}

	ringAPI, err := ring.RegisterAccount(body.RefreshToken, body.CallbackURL)
	if err != nil {
		writeRingError(w, err)
		return
	}

	api.ResponseJSON(w, map[string]string{
		"refreshToken": ringAPI.RefreshToken,
		"hardwareId":   ringAPI.HardwareID(),
	})
}

func apiRing(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	if query.Get("refresh_token") != "" {
		http.Error(w, "refresh_token query is not accepted", http.StatusBadRequest)
		return
	}

	if hardwareID := query.Get("hardware_id"); hardwareID != "" {
		ringAPI, ok := ring.ClientByHardwareID(hardwareID)
		if !ok {
			http.Error(w, "ring account is not registered", http.StatusNotFound)
			return
		}
		writeCameraSources(w, ringAPI, hardwareID)
		return
	}

	var ringAPI *ring.RingApi

	// Check auth method
	if email := query.Get("email"); email != "" {
		// Email/Password Flow
		password := query.Get("password")
		code := query.Get("code")

		var err error
		ringAPI, err = ring.NewRestClient(ring.EmailAuth{
			Email:    email,
			Password: password,
		}, nil)

		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		// Try authentication (this will trigger 2FA if needed)
		if _, err = ringAPI.GetAuth(code); err != nil {
			if ringAPI.Using2FA {
				// Return 2FA prompt
				api.ResponseJSON(w, map[string]interface{}{
					"needs_2fa": true,
					"prompt":    ringAPI.PromptFor2FA,
				})
				return
			}
			writeRingError(w, err)
			return
		}
	} else {
		http.Error(w, "either email/password or hardware_id is required", http.StatusBadRequest)
		return
	}

	writeCameraSources(w, ringAPI, "")
}

func writeCameraSources(w http.ResponseWriter, ringAPI *ring.RingApi, hardwareID string) {
	devices, err := ringAPI.FetchRingDevices()
	if err != nil {
		writeRingError(w, err)
		return
	}

	cleanQuery := url.Values{}
	if hardwareID != "" {
		cleanQuery.Set("hardware_id", hardwareID)
	} else {
		cleanQuery.Set("refresh_token", ringAPI.RefreshToken)
	}

	var items []*api.Source
	for _, camera := range devices.AllCameras {
		cleanQuery.Set("camera_id", fmt.Sprint(camera.ID))
		cleanQuery.Set("device_id", camera.DeviceID)

		// Stream source
		items = append(items, &api.Source{
			Name: camera.Description,
			URL:  "ring:?" + cleanQuery.Encode(),
		})

		// Snapshot source
		items = append(items, &api.Source{
			Name: camera.Description + " Snapshot",
			URL:  "ring:?" + cleanQuery.Encode() + "&snapshot",
		})
	}

	api.ResponseSources(w, items)
}

func writeRingError(w http.ResponseWriter, err error) {
	if ring.WriteAuthError(w, err) {
		return
	}
	http.Error(w, err.Error(), http.StatusInternalServerError)
}
