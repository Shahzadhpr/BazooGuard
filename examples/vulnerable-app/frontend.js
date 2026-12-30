// Intentionally vulnerable mini-app frontend sample.
const user = window.Bale.WebApp.initDataUnsafe.user;
const isAdmin = user.id === 12345;
if (isAdmin) document.getElementById("admin-panel").style.display = "block";

fetch("/api/profile", {
  method: "POST",
  body: JSON.stringify({ user_id: user.id }),
});
