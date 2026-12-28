import { NativeAuth } from "nsh-auth/native";
import "../App";

NativeAuth.prototype.platform = () => "linux";
NativeAuth.prototype.storeAvailable = () => Promise.resolve(false);
