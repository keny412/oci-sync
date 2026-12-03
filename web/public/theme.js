// SPDX-License-Identifier: Apache-2.0

// Runs before the first paint, so that the page never flashes in the wrong theme.
(function () {
  var t = null
  try { t = localStorage.getItem('theme') } catch (e) { /* storage may be blocked */ }
  var dark = t === 'dark' || (t !== 'light' && matchMedia('(prefers-color-scheme: dark)').matches)
  document.documentElement.classList.toggle('dark', dark)
})()
