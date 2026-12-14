// Formats UTC timestamps into the viewer's local timezone.
// Any element with a data-utc="<ISO-8601 UTC>" attribute has its text replaced
// with a clean local-time string, e.g. "14 Dec 2026, 8:08:58 PM".
// Storage stays UTC; this is display-only and correct for any viewer.
(function () {
  var opts = {
    day: "2-digit", month: "short", year: "numeric",
    hour: "numeric", minute: "2-digit", second: "2-digit"
  };
  var nodes = document.querySelectorAll("[data-utc]");
  for (var i = 0; i < nodes.length; i++) {
    var raw = nodes[i].getAttribute("data-utc");
    var d = new Date(raw);
    if (!isNaN(d.getTime())) {
      nodes[i].textContent = d.toLocaleString(undefined, opts);
    }
  }
})();
