import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";

const script = readFileSync(new URL("../../web/nsh-auth-redirect.js", import.meta.url), "utf8");

function visit(href, opener) {
  const posted = [];
  const address = new URL(href);
  const shown = { url: href, closed: false };
  const window = {
    close: () => {
      shown.closed = true;
    },
    opener: opener ? { postMessage: (data, origin) => posted.push({ via: "opener", data, origin }) } : null,
  };
  class Channel {
    constructor(name) {
      this.name = name;
    }
    postMessage(data) {
      posted.push({ via: this.name, data });
    }
    close() {}
  }
  const history = {
    replaceState: (_state, _title, path) => {
      shown.url = new URL(path, address).href;
    },
  };
  new Function("location", "history", "window", "BroadcastChannel", script)(address, history, window, Channel);
  return { posted, shown };
}

test("the redirect page hands the callback to the app's origin only and drops the code from the address", () => {
  const href = "https://app.example.test/auth/nsh-auth-redirect.html?code=c&state=s";
  const { posted, shown } = visit(href, true);
  expect(posted).toEqual([
    { via: "nsh-auth", data: href },
    { via: "opener", data: href, origin: "https://app.example.test" },
  ]);
  expect(shown.url).toBe("https://app.example.test/auth/nsh-auth-redirect.html");
  expect(shown.closed).toBe(true);
});

test("a severed opener still hears it on the channel", () => {
  const { posted } = visit("https://app.example.test/nsh-auth-redirect.html#code=c&state=s", false);
  expect(posted.map((message) => message.via)).toEqual(["nsh-auth"]);
});
