import { useCallback, useEffect, useState } from 'react';
import { Alert, Button, Divider, Input, InputNumber, Select, Space, Switch } from 'antd';
import { HttpUtil } from '@/utils';
import { useFormContext } from 'react-hook-form';
import { FormField } from '@/components/form/rhf';


type VpnStatus = { installed?: boolean; running?: boolean; version?: string; sessions?: number; traffic?: Record<string, number>; detail?: string };

function VpnStatusBar({ proto, label }: { proto: string; label: string }) {
  const [status, setStatus] = useState<VpnStatus | null>(null);
  const [busy, setBusy] = useState('');
  const act = useCallback(async (action: string) => {
    setBusy(action);
    try {
      const msg: any = await HttpUtil.post(`/panel/api/inbounds/vpnproto/${proto}/${action}`);
      if (msg?.obj) setStatus(msg.obj);
    } finally { setBusy(''); }
  }, [proto]);
  useEffect(() => { void act('status'); }, [act]);
  const traffic = status?.traffic ? Object.entries(status.traffic).map(([u, b]) => `${u}: ${(b / 1048576).toFixed(1)} MB`).join(' · ') : '';
  const text = !status ? `${label}: …`
    : !status.installed ? `${label}: not installed on server`
    : `${label}: ${status.running ? 'running' : 'stopped'}${status.version ? ` (${status.version})` : ''} · sessions: ${status.sessions ?? 0}${traffic ? ` · ${traffic}` : ''}`;
  return (
    <Alert type={status?.running ? 'success' : 'warning'} showIcon message={text}
      description={<Space wrap>
        <Button size="small" loading={busy === 'reload'} onClick={() => act('reload')}>Reload config</Button>
        <Button size="small" loading={busy === 'restart'} onClick={() => act('restart')}>Restart service</Button>
        <Button size="small" loading={busy === 'start'} onClick={() => act('start')}>Start service</Button>
        <Button size="small" loading={busy === 'stop'} onClick={() => act('stop')}>Stop service</Button>
        <Button size="small" loading={busy === 'status'} onClick={() => act('status')}>Refresh</Button>
      </Space>} />
  );
}

// IKEv2 / OpenConnect Protocol tab — mirrors reference panel:
// status bar, connection & addressing, crypto proposals, behavior.
export function Ikev2Fields() {
  const { control } = useFormContext();
  const F = ({ name, label, children }: any) => (
    <FormField control={control} name={`settings.${name}`} label={label}>{children}</FormField>
  );
  return (
    <>
      <VpnStatusBar proto="ikev2" label="strongSwan" />
      <Divider>Connection &amp; addressing</Divider>
      <F name="serverName" label="Server address (certificate ID)"><Input placeholder="panel.example.ir" /></F>
      <F name="pool" label="Client pool CIDR"><Input placeholder="10.10.10.0/24" /></F>
      <F name="dns" label="Pool DNS servers (IPv4)"><Input placeholder="1.1.1.1, 8.8.8.8" /></F>
      <F name="certFile" label="Certificate file"><Input placeholder="/root/cert/fullchain.pem" /></F>
      <F name="keyFile" label="Private key file"><Input placeholder="/root/cert/privkey.pem" /></F>
      <F name="eapMethod" label="EAP method"><Select options={[{ value: 'eap-mschapv2', label: 'EAP-MSCHAPv2' }]} /></F>
      <F name="maxSessions" label="Max sessions per client"><InputNumber min={1} /></F>
      <F name="mtu" label="Client MTU"><InputNumber min={576} max={1500} /></F>
      <F name="mssClamp" label="MSS clamp (TCP)"><InputNumber min={0} max={1460} /></F>
      <Divider>Crypto proposals</Divider>
      <F name="ikeProposals" label="IKE proposals"><Input /></F>
      <F name="espProposals" label="ESP proposals"><Input /></F>
      <Divider>Protocol behavior</Divider>
      <F name="fragmentation" label="IKE fragmentation (RFC 7383)"><Switch /></F>
      <F name="mobike" label="MOBIKE (RFC 4555)"><Switch /></F>
      <F name="forceUdp" label="Force UDP encapsulation (NAT-T)"><Switch /></F>
      <F name="dpdDelay" label="DPD delay"><Input placeholder="30s" /></F>
      <F name="dpdAction" label="DPD action"><Select options={['clear', 'restart', 'trap'].map(v => ({ value: v, label: v }))} /></F>
      <F name="ikeRekey" label="IKE rekey time"><Input placeholder="4h" /></F>
      <F name="childRekey" label="CHILD rekey time"><Input placeholder="1h" /></F>
      <F name="sendCert" label="Send certificate"><Select options={['always', 'ifasked', 'never'].map(v => ({ value: v, label: v }))} /></F>
      <Divider>Tunnel routing</Divider>
      <F name="tunnelMode" label="Tunnel mode"><Select options={[{ value: 'full', label: 'Full tunnel (0.0.0.0/0)' }, { value: 'split', label: 'Split tunnel' }]} /></F>
      <F name="localTs" label="Local traffic selectors"><Input placeholder="0.0.0.0/0" /></F>
    </>
  );
}

export function OpenConnectFields() {
  const { control } = useFormContext();
  const F = ({ name, label, children }: any) => (
    <FormField control={control} name={`settings.${name}`} label={label}>{children}</FormField>
  );
  return (
    <>
      <VpnStatusBar proto="openconnect" label="ocserv" />
      <Divider>Connection &amp; addressing</Divider>
      <F name="serverName" label="Server address (certificate ID)"><Input placeholder="panel.example.ir" /></F>
      <F name="pool" label="Client pool CIDR"><Input placeholder="192.168.60.0/24" /></F>
      <F name="dns" label="Pool DNS servers"><Input placeholder="1.1.1.1, 8.8.8.8" /></F>
      <F name="certFile" label="Certificate file"><Input placeholder="/root/cert/fullchain.pem" /></F>
      <F name="keyFile" label="Private key file"><Input placeholder="/root/cert/privkey.pem" /></F>
      <F name="maxSessions" label="Max same clients"><InputNumber min={1} /></F>
      <F name="mtu" label="Client MTU"><InputNumber min={576} max={1500} /></F>
      <F name="udpEnabled" label="UDP (DTLS) enabled"><Switch /></F>
      <F name="banner" label="Banner"><Input /></F>
    </>
  );
}
