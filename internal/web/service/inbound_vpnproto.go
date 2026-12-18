package service

import (
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/vpnproto"
)

// syncVPNProto applies IKEv2/OpenConnect inbound config to
// strongSwan/ocserv. Called after inbound create/update/delete.
func syncVPNProto(inbound *model.Inbound) {
	if inbound == nil || (inbound.Protocol != model.IKEv2 && inbound.Protocol != model.OpenConnect) {
		return
	}
	proto := string(inbound.Protocol)
	if !inbound.Enable {
		if err := vpnproto.Remove(proto, inbound.Id); err != nil {
			logger.Warning("vpnproto remove:", err)
		}
		return
	}
	settings, err := vpnproto.ParseSettings(inbound.Settings)
	if err != nil {
		logger.Warning("vpnproto settings:", err)
		return
	}
	if err := vpnproto.Apply(proto, inbound.Id, inbound.Port, settings); err != nil {
		logger.Warning("vpnproto apply (daemon may need install):", err)
	}
}

func removeVPNProto(inbound *model.Inbound) {
	if inbound == nil || (inbound.Protocol != model.IKEv2 && inbound.Protocol != model.OpenConnect) {
		return
	}
	if err := vpnproto.Remove(string(inbound.Protocol), inbound.Id); err != nil {
		logger.Warning("vpnproto remove:", err)
	}
}

// VPNProtoStatus for panel status bar.
func VPNProtoStatus(proto string) string { return vpnproto.Status(proto) }
