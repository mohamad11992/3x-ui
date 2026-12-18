import { Alert, Button, Divider, Form, Input, InputNumber, Select, Space, Switch } from 'antd';
import { useFormContext } from 'react-hook-form';
import { FormField } from '@/components/form/rhf';

// IKEv2 / OpenConnect Protocol tab — mirrors reference panel:
// status bar, connection & addressing, crypto proposals, behavior.
export function Ikev2Fields() {
  const { control } = useFormContext();
  const F = ({ name, label, children }: any) => (
    <FormField control={control} name={`settings.${name}`} label={label}>{children}</FormField>
  );
  return (
    <>
      <Alert type="success" showIcon message="strongSwan status: service managed by panel"
        description={<Space><Button size="small">Reload strongSwan config</Button><Button size="small">Restart service</Button><Button size="small">Start service</Button><Button size="small">Stop service</Button><Button size="small">Refresh</Button></Space>} />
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
      <Alert type="success" showIcon message="ocserv status: service managed by panel"
        description={<Space><Button size="small">Reload ocserv config</Button><Button size="small">Restart service</Button><Button size="small">Start service</Button><Button size="small">Stop service</Button><Button size="small">Refresh</Button></Space>} />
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
