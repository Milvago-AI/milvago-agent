const input = document.getElementById('provision'), status = document.getElementById('status');
async function state() {
  const result = await browser.runtime.sendMessage({type:'status'});
  input.disabled = !result?.ok || result.paired;
  status.textContent = !result?.ok ? 'Trousseau indisponible.' :
    result.paired ? 'Navigateur enrôlé. Vérifie son approbation dans la console locale.' : 'En attente du fichier.';
}
input.onchange = async () => {
  const file = input.files[0];
  if (!file) return;
  input.disabled = true;
  try {
    if (file.size > 8192) throw Error();
    const provision = JSON.parse(await file.text());
    const reply = await browser.runtime.sendMessage({type:'pair', provision});
    if (!reply?.ok) {
      if (reply?.reason === 'device_limit_reached') {
        status.textContent = 'La console locale a atteint sa limite de postes. Libère une place puis réessaie avec un fichier valide.';
        input.disabled = false;
        return;
      }
      if (reply?.reason === 'HTTP 401') {
        status.textContent = 'La console a refusé le jeton. Utilise un nouveau fichier d’enrôlement.';
        input.disabled = false;
        return;
      }
      throw Error();
    }
    await state();
  } catch { status.textContent = 'Échec de l’enrôlement. Vérifie le fichier, son échéance et la connexion à localhost.'; input.disabled = false; }
  finally { input.value = ''; }
};
state().catch(() => { input.disabled = true; status.textContent = 'Extension indisponible.'; });
