import { z } from 'zod';

export const OpenConnectClientSchema = z.object({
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
export type OpenConnectClient = z.infer<typeof OpenConnectClientSchema>;

export const OpenConnectInboundSettingsSchema = z.object({
  clients: z.array(OpenConnectClientSchema).default([]),
  serverName: z.string().default(''),
  certFile: z.string().default(''),
  keyFile: z.string().default(''),
  pool: z.string().default('192.168.60.0/24'),
  dns: z.string().default('1.1.1.1, 8.8.8.8'),
  maxSessions: z.number().int().min(0).default(1),
  mtu: z.number().int().min(0).default(1400),
  mssClamp: z.number().int().min(0).optional(),
  udpEnabled: z.boolean().default(true),
  banner: z.string().default(''),
});
export type OpenConnectInboundSettings = z.infer<typeof OpenConnectInboundSettingsSchema>;
