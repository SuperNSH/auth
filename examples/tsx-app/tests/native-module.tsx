import { NativeAuth } from "nsh-auth/native";
import "../App";

NativeAuth.prototype.platform = () => "ios";
NativeAuth.prototype.storeAvailable = () => Promise.resolve(false);
NativeAuth.prototype.prepare = (redirectUri) => redirectUri;
NativeAuth.prototype.open = (_url, state) =>
  Promise.resolve(`nsh.auth.sandbox://callback?code=sandbox-code&state=${state}`);
