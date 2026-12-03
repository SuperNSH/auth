import { mount } from "nsh";
import { createAppRoot } from "./src/app";
import { AccountScreen } from "./src/screens/account-screen";

mount(createAppRoot(AccountScreen));
