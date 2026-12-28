import { host, mount, signal, Text, View } from "nsh";
import { Input } from "nsh/base";
import { createAuth, type AuthConfig, type Platform, type ProviderId } from "nsh-auth";
import { nativePlatform } from "nsh-auth/testing";

const PROVIDERS: ProviderId[] = ["google", "facebook", "discord", "github", "apple", "microsoft", "x", "oidc", "mock"];

const brokerParam = host.params.brokerUrl;

function audienceOf(value: unknown): string | undefined {
  return typeof value === "string" && value ? value : undefined;
}

const audiencesParam = host.params.nativeAudiences;
const nativeAudiences =
  audiencesParam && typeof audiencesParam === "object" && !Array.isArray(audiencesParam)
    ? {
        google: audienceOf((audiencesParam as Record<string, unknown>).google),
        apple: audienceOf((audiencesParam as Record<string, unknown>).apple),
      }
    : undefined;

const authorizeUrlDraft = signal("");

interface FakeSheet {
  platform: string;
  answer: "approve" | "cancel" | "hang";
  stored?: string;
}

const nativeSaved = signal("");
const sheetOpens = signal(0);

function fakePlatform(fake: FakeSheet): Platform {
  const values = new Map<string, string>(fake.stored ? [["nsh-auth:session", fake.stored]] : []);
  let redirect = "";
  return {
    name: () => fake.platform,
    hasNativeSignIn: () => false,
    prepare: (redirectUri) => {
      redirect = redirectUri.replace("//127.0.0.1/", "//127.0.0.1:9999/");
      return redirect;
    },
    open: (_url, state) => {
      sheetOpens.set(sheetOpens() + 1);
      if (fake.answer === "approve") return Promise.resolve(`${redirect}?code=sandbox-code&state=${state}`);
      if (fake.answer === "cancel") {
        return Promise.reject(Object.assign(new Error("the sheet was closed"), { code: "access_denied" }));
      }
      return new Promise<string>(() => {});
    },
    cancel: () => {},
    signInNative: async () => null,
    signOutNative: async () => {},
    storeAvailable: async () => true,
    storeLoad: async (key) => values.get(key) ?? null,
    storeSave: async (key, value) => {
      values.set(key, value);
      nativeSaved.set("saved");
    },
    storeClear: async (key) => {
      values.delete(key);
      nativeSaved.set("cleared");
    },
  };
}

function browserOnlyPlatform(): Platform {
  return { ...fakePlatform({ platform: "linux", answer: "hang" }), storeAvailable: async () => false };
}

function platformWithoutModule(): Platform {
  return nativePlatform(() => Promise.reject(new ReferenceError("could not load module 'nsh-auth/native'")));
}

const fakeSheet = host.params.fakeSheet as unknown as FakeSheet | undefined;
const platform = fakeSheet
  ? fakePlatform(fakeSheet)
  : host.params.noNativeModule === true
    ? platformWithoutModule()
    : host.params.browserOnly === true
      ? browserOnlyPlatform()
      : undefined;
const overrides = (host.params.config ?? {}) as unknown as Partial<AuthConfig>;

const auth = createAuth({
  clientId: "nsh-auth-sandbox.apps.googleusercontent.com",
  redirectUri: "nsh.auth.sandbox://callback",
  brokerUrl: typeof brokerParam === "string" ? brokerParam : undefined,
  nativeAudiences,
  storage: fakeSheet || host.available() ? "auto" : "memory",
  platform,
  clock: { nowMs: () => Date.now() },
  onAuthorizeUrl: (url) => authorizeUrlDraft.set(url),
  ...overrides,
});

const firstOutcome = signal("");

function signInTwice(): void {
  auth.signIn("mock").then(
    () => firstOutcome.set("resolved"),
    (cause: unknown) => firstOutcome.set(cause instanceof Error ? cause.message : String(cause)),
  );
  auth.signIn("mock").catch(() => {});
}

const callbackDraft = signal("");

const autoSignIn = host.params.autoSignIn;
const autoSignInGap = host.params.autoSignInGapMs;
if (Array.isArray(autoSignIn)) {
  const gap = typeof autoSignInGap === "number" ? autoSignInGap : 0;
  autoSignIn.forEach((provider, index) => {
    if (typeof provider !== "string") return;
    setTimeout(() => auth.signIn(provider as ProviderId).catch(() => {}), index * gap);
  });
}

const redirectFailure = signal("");

async function submitCallback(): Promise<void> {
  try {
    await auth.handleRedirect(callbackDraft());
  } catch (cause) {
    redirectFailure.set(cause instanceof Error ? cause.message : String(cause));
  }
  callbackDraft.set("");
}

async function refreshEight(): Promise<void> {
  try {
    await Promise.all(Array.from({ length: 8 }, () => auth.refresh()));
  } catch {
  }
}

function App() {
  return (
    <View class="flex-1 gap-2 bg-background p-4">
      <Text testID="status" class="text-foreground">{`status ${auth.status()}`}</Text>
      <If when={auth.status() === "authorizing" ? authorizeUrlDraft() : ""}>
        {(url) => (
          <Text testID="authorize-url" class="text-muted-foreground">
            {url()}
          </Text>
        )}
      </If>
      <If when={auth.status() !== "idle" && auth.status() !== "error"}>
        <Text
          testID="sign-out-anytime"
          role="button"
          accessibilityLabel="Sign out now"
          onPress={() => auth.signOut().catch(() => {})}
          class="text-primary"
        >
          Sign out now
        </Text>
      </If>
      <Text testID="cancel" role="button" accessibilityLabel="Cancel sign in" onPress={() => auth.cancel()} class="text-muted-foreground">
        Cancel
      </Text>
      <Text testID="sign-in-twice" role="button" accessibilityLabel="Sign in twice" onPress={() => signInTwice()} class="text-muted-foreground">
        Twice
      </Text>
      <Text testID="first-outcome" class="text-muted-foreground">{`first ${firstOutcome()}`}</Text>
      <Text testID="native-store" class="text-muted-foreground">{`native ${nativeSaved()}`}</Text>
      <Text testID="sheets" class="text-muted-foreground">{`sheets ${sheetOpens()}`}</Text>
      <If when={auth.error()}>
        {(failure) => (
          <View>
            <Text testID="error" role="alert" class="text-destructive">
              {`error ${failure().code}`}
            </Text>
            <Text testID="error-secrets" class="text-muted-foreground">
              {`secrets ${/[?&](code|code_verifier)=/.test(failure().message) ? "shown" : "hidden"}`}
            </Text>
          </View>
        )}
      </If>
      <Text testID="redirect-failure" class="text-muted-foreground">{`redirect ${redirectFailure()}`}</Text>
      <If
        when={auth.session()}
        else={
          <View class="gap-2">
            <Each of={PROVIDERS}>
              {(provider) => (
                <Text
                  testID={`sign-in-${provider()}`}
                  role="button"
                  accessibilityLabel={`Sign in with ${provider()}`}
                  onPress={() => auth.signIn(provider()).catch(() => {})}
                  class="text-primary"
                >
                  {`Sign in with ${provider()}`}
                </Text>
              )}
            </Each>
            <Text
              testID="sign-in-native-facebook"
              role="button"
              accessibilityLabel="Native-only sign in with Facebook"
              onPress={() => auth.signInNative("facebook").catch(() => {})}
              class="text-muted-foreground"
            >
              Native-only Facebook
            </Text>
          </View>
        }
      >
        {(current) => (
          <View class="gap-2">
            <Text testID="session-provider" class="text-foreground">{`provider ${current().provider}`}</Text>
            <If when={auth.user()}>
              {(who) => (
                <Text testID="user-name" class="text-foreground">{`user ${who().name ?? who().id}`}</Text>
              )}
            </If>
            <Text testID="session-scope" class="text-foreground">{`scope ${current().scope}`}</Text>
            <Text testID="session-expires" class="text-foreground">{`expires ${current().expiresAt}`}</Text>
            <Text
              testID="refresh"
              role="button"
              accessibilityLabel="Refresh"
              onPress={() => auth.refresh().catch(() => {})}
              class="text-primary"
            >
              Refresh
            </Text>
            <Text
              testID="refresh-8"
              role="button"
              accessibilityLabel="Refresh eight times"
              onPress={() => refreshEight()}
              class="text-primary"
            >
              Refresh 8x
            </Text>
            <Text
              testID="sign-out"
              role="button"
              accessibilityLabel="Sign out"
              onPress={() => auth.signOut().catch(() => {})}
              class="text-primary"
            >
              Sign out
            </Text>
          </View>
        )}
      </If>
      <Input
        testID="callback-url"
        accessibilityLabel="Callback URL"
        placeholder="paste the callback URL here"
        value={callbackDraft()}
        onChange={({ value }) => callbackDraft.set(value)}
        autoCapitalize="none"
        autoCorrect={false}
        class="rounded-(--radius) border border-input px-3 py-2"
      />
      <Text
        testID="submit-callback"
        role="button"
        accessibilityLabel="Use callback"
        onPress={() => submitCallback()}
        class="text-primary"
      >
        Use callback
      </Text>
    </View>
  );
}

mount(App);
