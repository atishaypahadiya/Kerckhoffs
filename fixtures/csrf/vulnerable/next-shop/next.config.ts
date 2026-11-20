// KERCKHOFFS fixture. Local only, never deployed, never installed.
import type { NextConfig } from 'next';

const config: NextConfig = {
  experimental: {
    serverActions: {
      allowedOrigins: ['*.vercel.app'],
    },
  },
};

export default config;
