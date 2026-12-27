#!/usr/bin/env node
import { startBroker } from "./server.mjs";

function portFromArgs(argv) {
  const flagIndex = argv.indexOf("--port");
  if (flagIndex !== -1 && argv[flagIndex + 1] !== undefined) return Number(argv[flagIndex + 1]);
  const eq = argv.find((a) => a.startsWith("--port="));
  if (eq) return Number(eq.slice("--port=".length));
  return 8756;
}

const port = portFromArgs(process.argv);
if (!Number.isInteger(port) || port < 0 || port > 65535) {
  console.error(`invalid --port: ${process.argv.join(" ")}`);
  process.exit(1);
}

const env = process.env;
const github =
  env.GITHUB_CLIENT_ID || env.GITHUB_CLIENT_SECRET
    ? { clientId: env.GITHUB_CLIENT_ID || env.BROKER_CLIENT_ID, clientSecret: env.GITHUB_CLIENT_SECRET }
    : undefined;
const google =
  env.GOOGLE_CLIENT_ID || env.GOOGLE_CLIENT_SECRET
    ? { clientId: env.GOOGLE_CLIENT_ID, clientSecret: env.GOOGLE_CLIENT_SECRET }
    : undefined;
const apple = [env.APPLE_TEAM_ID, env.APPLE_KEY_ID, env.APPLE_PRIVATE_KEY, env.APPLE_CLIENT_ID, env.APPLE_BUNDLE_ID].some(Boolean)
  ? {
      teamId: env.APPLE_TEAM_ID,
      keyId: env.APPLE_KEY_ID,
      privateKey: env.APPLE_PRIVATE_KEY,
      clientId: env.APPLE_CLIENT_ID,
      bundleId: env.APPLE_BUNDLE_ID,
    }
  : undefined;

const endpoints = {};
if (env.BROKER_TOKEN_URL) endpoints.githubToken = env.BROKER_TOKEN_URL;
if (env.BROKER_GITHUB_API_URL) endpoints.githubApi = env.BROKER_GITHUB_API_URL;

let broker;
try {
  broker = await startBroker({
    port,
    github,
    google,
    apple,
    endpoints,
    appRedirectUri: env.APP_REDIRECT_URI,
    publicUrl: env.BROKER_PUBLIC_URL,
    relayKey: env.BROKER_RELAY_KEY,
  });
} catch (error) {
  console.error(error.message);
  process.exit(1);
}
console.log(`BROKER_URL=${broker.url}`);
console.log(`broker providers: ${broker.providers.join(", ")}`);

const shutdown = () => {
  broker.close().then(() => process.exit(0));
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
