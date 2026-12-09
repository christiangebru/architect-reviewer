// Builds adre/static/adre.css, the stylesheet the web UI serves (so it works
// offline). Rebuild after adding Tailwind classes to adre/web.py:
//   scripts/build-css.sh
module.exports = {
  content: ["./adre/web.py"],
  theme: { extend: {} },
  plugins: [],
};
