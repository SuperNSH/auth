---
title: Sign-In & Session Restore
summary: Restore an existing session on launch, sign in with Microsoft, and sign out in TSX.
---

## Complete TSX Screen

`createAuth` loads a stored session when it starts, and removes it if it has expired. The session survives a restart only when a host provides storage. The user profile is not stored, so `auth.user()` is `null` after a restore.

Register the app and add `"schemes": ["com.example.app"]` to `nsh.json`, as in the [overview](/auth/latest/docs/overview/).

```tsx
import { mount, Text, View } from "nsh";
import { Button } from "nsh/base";
import { createAuth } from "nsh-auth";

const auth = createAuth({
  clientId: "your-client-id",
  redirectUri: "com.example.app://callback",
});

export function AccountScreen() {
  return (
    <View>
      <Text>{auth.error()?.message ?? auth.status()}</Text>
      {auth.session() ? (
        <View>
          <Text>{`Signed in as ${auth.user()?.email ?? "your account"}`}</Text>
          <Button onPress={() => auth.signOut().catch(() => {})}>Sign out</Button>
        </View>
      ) : (
        <Button onPress={() => auth.signIn("microsoft").catch(() => {})}>Sign in with Microsoft</Button>
      )}
    </View>
  );
}

mount(AccountScreen);
```
