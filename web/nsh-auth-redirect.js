(() => {
  const href = location.href;
  history.replaceState(null, "", location.pathname);
  if (typeof BroadcastChannel === "function") {
    const channel = new BroadcastChannel("nsh-auth");
    channel.postMessage(href);
    channel.close();
  }
  if (window.opener) window.opener.postMessage(href, location.origin);
  window.close();
})();
