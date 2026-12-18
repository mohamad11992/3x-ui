import { z } from 'zod';

export const Ikev2ClientSchema = z.object({
  email: z.string().min(1),
  password: z.string().default(''),
  limitIp: z.number().int().min(0).default(0),
  totalGB: z.number().int().min(0).default(0),
  expiryTime: z.number().int().default(0),
  enable: z.boolean().default(true),
  tgId: z.union([z.number(), z.string()]).transform((v) => Number(v) || 0).default(0),
  subId: z.string().default(''),
  comment: z.string().default(''),
  reset: z.number().int().min(0).default(0),
  created_at: z.number().int().optional(),
  updated_at: z.number().int().optional(),
});
export type Ikev2Client = z.infer<typeof Ikev2ClientSchema>;

export const Ikev2InboundSettingsSchema = z.object({
  clients: z.array(Ikev2ClientSchema).default([]),
  serverName: z.string().default(''),
  certFile: z.string().default(''),
  keyFile: z.string().default(''),
  pool: z.string().default('10.10.10.0/24'),
  dns: z.string().default('1.1.1.1, 8.8.8.8'),
  eapMethod: z.string().default('eap-mschapv2'),
  maxSessions: z.number().int().min(0).default(2),
  mtu: z.number().int().min(0).default(1400),
  mssClamp: z.number().int().min(0).default(1360),
  ikeProposals: z.string().default(''),
  espProposals: z.string().default(''),
  fragmentation: z.boolean().default(true),
  mobike: z.boolean().default(true),
  forceUdp: z.boolean().default(true),
  dpdDelay: z.string().default('30s'),
  dpdTimeout: z.string().optional(),
  dpdAction: z.string().default('clear'),
  ikeRekey: z.string().default('4h'),
  childRekey: z.string().default('1h'),
  natKeepalive: z.string().optional(),
  sendCert: z.string().default('always'),
  tunnelMode: z.string().default('full'),
  localTs: z.string().default('0.0.0.0/0'),
});
export type Ikev2InboundSettings = z.infer<typeof Ikev2InboundSettingsSchema>;
