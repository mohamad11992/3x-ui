package service

import (
	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/vpnproto"
)

// syncVPNProto applies IKEv2/OpenConnect inbound config to
// strongSwan/ocserv. Called after inbound create/update/delete and
// after any client change touching the inbound. Clients come from the
// global clients table (attached via client_inbounds) merged with any
// clients embedded in settings, so adding a client in the Clients
// page with a username (email) + password is all it takes.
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
	settings.Clients = mergeVPNClients(settings.Clients, attachedVPNClients(inbound.Id))
	if err := vpnproto.Apply(proto, inbound.Id, inbound.Port, settings); err != nil {
		logger.Warning("vpnproto apply:", err)
	}
}

func attachedVPNClients(inboundId int) []vpnproto.Client {
	db := database.GetDB()
	if db == nil {
		return nil
	}
	var records []model.ClientRecord
	err := db.Model(&model.ClientRecord{}).
		Joins("JOIN client_inbounds ON client_inbounds.client_id = clients.id").
		Where("client_inbounds.inbound_id = ?", inboundId).
		Find(&records).Error
	if err != nil {
		logger.Warning("vpnproto clients:", err)
		return nil
	}
	out := make([]vpnproto.Client, 0, len(records))
	for _, r := range records {
		out = append(out, vpnproto.Client{
			Email:      r.Email,
			Password:   r.Password,
			Enable:     r.Enable,
			ExpiryTime: r.ExpiryTime,
			TotalGB:    r.TotalGB,
		})
	}
	return out
}

func mergeVPNClients(embedded, attached []vpnproto.Client) []vpnproto.Client {
	byEmail := make(map[string]vpnproto.Client, len(embedded)+len(attached))
	order := []string{}
	for _, c := range append(append([]vpnproto.Client{}, embedded...), attached...) {
		if c.Email == "" {
			continue
		}
		if _, seen := byEmail[c.Email]; !seen {
			order = append(order, c.Email)
		}
		byEmail[c.Email] = c // attached (Clients page) wins
	}
	out := make([]vpnproto.Client, 0, len(order))
	for _, email := range order {
		out = append(out, byEmail[email])
	}
	return out
}

// applyLocalVPNProto re-applies one inbound after a client change,
// mirroring applyLocalTuic/applyLocalMtproto.
func (s *InboundService) applyLocalVPNProto(inboundId int) {
	inbound, err := s.GetInbound(inboundId)
	if err != nil || inbound == nil || inbound.NodeID != nil {
		return
	}
	syncVPNProto(inbound)
}

// SyncAllVPNProto re-applies every local IKEv2/OpenConnect inbound;
// called on panel startup so NAT/config survive reboots.
func SyncAllVPNProto() {
	db := database.GetDB()
	if db == nil {
		return
	}
	var inbounds []*model.Inbound
	if err := db.Model(model.Inbound{}).
		Where("protocol IN ? AND node_id IS NULL", []model.Protocol{model.IKEv2, model.OpenConnect}).
		Find(&inbounds).Error; err != nil {
		return
	}
	for _, ib := range inbounds {
		syncVPNProto(ib)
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

// VPNProtoAction runs a status-bar action and returns fresh status.
func VPNProtoAction(proto, action string) (vpnproto.StatusInfo, error) {
	info, err := vpnproto.Action(proto, action)
	if err == nil && action == "reload" {
		SyncAllVPNProto()
		info = vpnproto.StatusDetail(proto)
	}
	return info, err
}
