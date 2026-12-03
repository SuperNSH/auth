import { cleanup, effect, host, Text, View } from "nsh";
import type { JSX } from "nsh";
import {
  authBusy,
  authConfig,
  authReady,
  handleRedirect,
  initAuth,
  refreshSession,
  session,
  signIn,
  signOut,
} from "./auth";
import { SignInScreen } from "./screens/sign-in-screen";

type AccountScreenComponent = (props: { onSignOut: () => void }) => JSX.Element;

export function createAppRoot(AccountScreen: AccountScreenComponent) {
  return function AppRoot() {
    effect(() => {
      void initAuth();
    });
    return (
      <If
        when={authReady()}
        else={
          <View class="flex-1 items-center justify-center bg-background">
            <Text class="text-sm text-muted-foreground">Loading…</Text>
          </View>
        }
      >
        {() => <AuthRoot AccountScreen={AccountScreen} />}
      </If>
    );
  };
}

function AuthRoot(props: { AccountScreen: AccountScreenComponent }) {
  const stopRedirect = host.on("auth.redirect", (payload) => {
    const url = (payload as { url?: unknown } | null)?.url;
    if (typeof url === "string") void handleRedirect(url).catch(() => {});
  });
  cleanup(stopRedirect);

  const stopRefreshBurst = host.on("auth.test.refreshBurst", (payload) => {
    const count = (payload as { count?: unknown } | null)?.count;
    if (typeof count === "number" && count > 0) {
      void Promise.all(Array.from({ length: count }, () => refreshSession().catch(() => {})));
    }
  });
  cleanup(stopRefreshBurst);

  effect(() => {
    const start = authConfig().autoStart;
    if (start) void signIn(start).catch(() => {});
  });

  const Screen = props.AccountScreen;
  return (
    <View class="flex-1 bg-background">
      <If when={session()} else={<SignInScreen busy={authBusy()} onStart={(provider) => void signIn(provider).catch(() => {})} />}>
        {() => <Screen onSignOut={() => void signOut().catch(() => {})} />}
      </If>
    </View>
  );
}
