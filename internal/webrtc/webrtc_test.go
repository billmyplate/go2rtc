package webrtc

import (
	"encoding/json"
	"testing"

	"github.com/AlexxIT/go2rtc/internal/api/ws"
	pion "github.com/pion/webrtc/v4"
)

func TestWebRTCAPIv1(t *testing.T) {
	raw := `{"type":"webrtc/offer","value":"v=0\n..."}`
	msg := new(ws.Message)
	err := json.Unmarshal([]byte(raw), msg)
	if err != nil {
		t.Fatal(err)
	}

	if got := msg.String(); got != "v=0\n..." {
		t.Fatalf("message = %q, want %q", got, "v=0\n...")
	}
}

func TestWebRTCAPIv2(t *testing.T) {
	raw := `{"type":"webrtc","value":{"type":"offer","sdp":"v=0\n...","ice_servers":[{"urls":["stun:stun.l.google.com:19302"]}]}}`
	msg := new(ws.Message)
	err := json.Unmarshal([]byte(raw), msg)
	if err != nil {
		t.Fatal(err)
	}

	var offer struct {
		Type       string           `json:"type"`
		SDP        string           `json:"sdp"`
		ICEServers []pion.ICEServer `json:"ice_servers"`
	}
	err = msg.Unmarshal(&offer)
	if err != nil {
		t.Fatal(err)
	}

	if offer.Type != "offer" {
		t.Fatalf("offer type = %q, want offer", offer.Type)
	}
	if offer.SDP != "v=0\n..." {
		t.Fatalf("SDP = %q, want %q", offer.SDP, "v=0\n...")
	}
	if len(offer.ICEServers) == 0 || len(offer.ICEServers[0].URLs) == 0 {
		t.Fatal("missing ICE server URL")
	}
	if got := offer.ICEServers[0].URLs[0]; got != "stun:stun.l.google.com:19302" {
		t.Fatalf("ICE server URL = %q, want stun:stun.l.google.com:19302", got)
	}
}

func TestPeerConfigFromOptions(t *testing.T) {
	defaultPionConf = pion.Configuration{
		ICEServers: []pion.ICEServer{
			{URLs: []string{"stun:stun.l.google.com:19302"}},
		},
		SDPSemantics: pion.SDPSemanticsUnifiedPlanWithFallback,
	}

	if PeerConfigFromOptions(nil, nil) != nil {
		t.Fatal("expected nil config when no overrides")
	}

	overrideServers := []pion.ICEServer{
		{URLs: []string{"turn:turn.example.com:3478"}, Username: "u", Credential: "p"},
	}
	conf := PeerConfigFromOptions(overrideServers, nil)
	if conf == nil {
		t.Fatal("expected config")
	}
	if conf.ICEServers[0].URLs[0] != overrideServers[0].URLs[0] {
		t.Fatalf("ICE servers = %#v", conf.ICEServers)
	}
	if conf.SDPSemantics != defaultPionConf.SDPSemantics {
		t.Fatalf("SDPSemantics = %v", conf.SDPSemantics)
	}

	policy := pion.ICETransportPolicyRelay
	conf = PeerConfigFromOptions(nil, &policy)
	if conf == nil {
		t.Fatal("expected config")
	}
	if conf.ICEServers[0].URLs[0] != defaultPionConf.ICEServers[0].URLs[0] {
		t.Fatalf("ICE servers = %#v", conf.ICEServers)
	}
	if conf.ICETransportPolicy != pion.ICETransportPolicyRelay {
		t.Fatalf("policy = %v", conf.ICETransportPolicy)
	}

	conf = PeerConfigFromOptions(overrideServers, &policy)
	if conf == nil {
		t.Fatal("expected config")
	}
	if conf.ICEServers[0].URLs[0] != overrideServers[0].URLs[0] {
		t.Fatalf("ICE servers = %#v", conf.ICEServers)
	}
	if conf.ICETransportPolicy != pion.ICETransportPolicyRelay {
		t.Fatalf("policy = %v", conf.ICETransportPolicy)
	}
}

func TestJSONWebRTCOffer(t *testing.T) {
	raw := `{
		"type":"offer",
		"sdp":"v=0\n...",
		"ice_servers":[{"urls":["turn:turn.example.com:3478"],"username":"u","credential":"p"}],
		"ice_transport_policy":"relay"
	}`

	var req jsonWebRTCOffer
	err := json.Unmarshal([]byte(raw), &req)
	if err != nil {
		t.Fatal(err)
	}
	if req.Type != "offer" {
		t.Fatalf("type = %q", req.Type)
	}
	if req.SDP != "v=0\n..." {
		t.Fatalf("SDP = %q", req.SDP)
	}
	if req.ICEServers[0].URLs[0] != "turn:turn.example.com:3478" {
		t.Fatalf("url = %q", req.ICEServers[0].URLs[0])
	}
	if req.ICEServers[0].Username != "u" {
		t.Fatalf("username = %q", req.ICEServers[0].Username)
	}
	if req.ICETransportPolicy == nil || *req.ICETransportPolicy != pion.ICETransportPolicyRelay {
		t.Fatalf("policy = %v", req.ICETransportPolicy)
	}
}
