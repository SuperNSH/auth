import { mount, signal, Text, View } from "nsh";
import { createAuth } from "nsh-auth";
import { NativeAuth } from "nsh-auth/native";

const native = new NativeAuth();
const platform = native.platform();
const desktop = platform === "linux" || platform === "macos" || platform === "windows";
const last = signal("starting");

function say(line: string): void {
  console.log(`NSH_AUTH_E2E ${line}`);
  last.set(line);
}

const auth = createAuth({
  clientId: "nsh-auth-e2e",
  redirectUri: desktop ? "http://127.0.0.1/callback" : "nsh.auth.sandbox://callback",
  storage: "native",
  mockBaseUrl: "http://127.0.0.1:8755",
  onAuthorizeUrl: (url) => say(`authorize ${url}`),
});

const pause = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

async function probeStore(): Promise<void> {
  const key = "nsh-auth:e2e-probe";
  const long = "x".repeat(6000);
  await native.storeSave(key, long);
  const back = await native.storeLoad(key);
  await native.storeClear(key);
  const gone = await native.storeLoad(key);
  say(back === long && (gone === null || gone === undefined) ? "store ok" : "store mismatch");
}

async function run(): Promise<void> {
  say(`platform ${platform}`);
  await probeStore();
  await pause(3000);
  say(`restored ${auth.status()} ${auth.user()?.id ?? "-"}`);
  if (auth.session()) {
    await auth.refresh();
    say(`refreshed ${auth.status()}`);
    await auth.signOut();
    say(`signed-out ${auth.status()}`);
    return;
  }
  await auth.signIn("mock");
  say(`signed-in ${auth.status()} ${auth.user()?.id ?? "-"}`);
}

run().catch((cause: unknown) => {
  const failure = cause as { code?: string; message?: string };
  say(`failed ${failure.code ?? "-"} ${failure.message ?? String(cause)}`);
});

mount(() => (
  <View class="flex-1 items-center justify-center bg-background">
    <Text class="text-foreground">{last()}</Text>
  </View>
));
