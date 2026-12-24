---
title: Sign-In & Session Restore
summary: Restore an existing session on launch, sign in with Google, and sign out cleanly in TSX.
---

## Complete TSX Screen

```tsx
import { Button, Text, View } from "nsh";
import { createAuth, MemoryStore } from "nsh-auth";

const auth = createAuth({
  store: new MemoryStore(),
  providers: {
    google: {
      clientId: "your-client-id.apps.googleusercontent.com",
      redirectUri: "com.example.app://callback",
    },
  },
});

export function AccountScreen() {
  const user = auth.user.get();

  if (user) {
    return (
      <View>
        <Text>{`Signed in as ${user.email ?? user.sub}`}</Text>
        <Button onPress={() => auth.signOut()}>Sign out</Button>
      </View>
    );
  }

  return (
    <View>
      <Button onPress={() => auth.signIn("google")}>Sign in with Google</Button>
    </View>
  );
}
```
