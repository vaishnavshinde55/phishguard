// Dependency-free funnel bar chart for the campaign dashboard.
// Draws Opened → Clicked → Submitted on a <canvas>, no external libraries.
(function () {
  var canvas = document.getElementById("funnel");
  if (!canvas || !window.PG_STATS) return;

  var ctx = canvas.getContext("2d");
  var W = canvas.width, H = canvas.height;
  var pad = { top: 20, right: 20, bottom: 36, left: 20 };

  var data = [
    { label: "Opened", value: window.PG_STATS.opened, color: "#2f81f7" },
    { label: "Clicked", value: window.PG_STATS.clicked, color: "#d29922" },
    { label: "Submitted", value: window.PG_STATS.submitted, color: "#da3633" }
  ];

  var maxVal = Math.max(1, data[0].value, data[1].value, data[2].value);
  var plotW = W - pad.left - pad.right;
  var plotH = H - pad.top - pad.bottom;
  var barGap = 28;
  var barW = (plotW - barGap * (data.length - 1)) / data.length;

  ctx.clearRect(0, 0, W, H);
  ctx.textAlign = "center";

  data.forEach(function (d, i) {
    var x = pad.left + i * (barW + barGap);
    var h = (d.value / maxVal) * plotH;
    var y = pad.top + (plotH - h);

    // bar
    ctx.fillStyle = d.color;
    roundRect(ctx, x, y, barW, h, 8);
    ctx.fill();

    // value on top
    ctx.fillStyle = "#e6edf3";
    ctx.font = "600 16px -apple-system, Segoe UI, Roboto, sans-serif";
    ctx.fillText(String(d.value), x + barW / 2, y - 8);

    // label below
    ctx.fillStyle = "#8b949e";
    ctx.font = "13px -apple-system, Segoe UI, Roboto, sans-serif";
    ctx.fillText(d.label, x + barW / 2, H - 12);
  });

  function roundRect(c, x, y, w, h, r) {
    if (h < r) r = h / 2;
    c.beginPath();
    c.moveTo(x + r, y);
    c.arcTo(x + w, y, x + w, y + h, r);
    c.arcTo(x + w, y + h, x, y + h, r);
    c.arcTo(x, y + h, x, y, r);
    c.arcTo(x, y, x + w, y, r);
    c.closePath();
  }
})();
