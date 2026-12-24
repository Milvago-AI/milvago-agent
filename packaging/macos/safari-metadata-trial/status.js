const button = document.getElementById('open'), status = document.getElementById('status');
browser.runtime.sendMessage({type:'status'}).then(reply => {
  if (!reply?.ok) throw Error();
  button.hidden = reply.paired;
  button.disabled = reply.paired;
  status.textContent = reply.paired ? 'Navigateur enrôlé auprès de la console locale.' : 'Associe ce navigateur à la console locale.';
}).catch(() => { status.textContent = 'Trousseau indisponible.'; });
button.onclick = async () => {
  button.disabled = true;
  try {
    const reply = await browser.runtime.sendMessage({type:'open-pair'});
    if (!reply?.ok) throw Error();
    // Safari dismisses its popover when the new tab takes focus.
    button.disabled = false;
  } catch {
    status.textContent = 'Impossible d’ouvrir l’onglet d’enrôlement.';
    button.disabled = false;
  }
};
