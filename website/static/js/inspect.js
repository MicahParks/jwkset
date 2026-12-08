$(function () {
  toolStart();
  let jwkInspectButton = $('#jwk-inspect-button');
  let jwkInput = $('#jwk-input');
  let inspectResults = $('#inspect-results');
  let inspectKeys = $('#inspect-keys');
  let publicSet = $('#public-set');
  let publicSetCopy = $('#public-set-copy');
  let publicSetText = $('#public-set-text');
  let resultButton = $('#result-button');
  let resultText = $('#result-text');
  let setWarning = $('#set-warning');

  jwkInput.on('input', function () {
    let jwk = jwkInput.val();
    if (jwk) {
      jwkInspectButton.prop('disabled', false);
      jwkInspectButton.removeClass('cursor-not-allowed').addClass('cursor-pointer');
      jwkInspectButton.removeClass('bg-indigo-400').addClass('bg-indigo-600 hover:bg-indigo-500');
    } else {
      jwkInspectButton.prop('disabled', true);
      jwkInspectButton.removeClass('cursor-pointer').addClass('cursor-not-allowed');
      jwkInspectButton.removeClass('bg-indigo-600 hover:bg-indigo-500').addClass('bg-indigo-400');
    }
  });

  publicSetCopy.on('click', function () {
    navigator.clipboard.writeText(publicSetText.text());
  });

  function showSet(data) {
    let invalid = data.keys.filter(k => k.error).length;
    let secret = data.keys.some(k => k.material === 'private' || k.material === 'secret');
    let parts = [`${data.keys.length} ${data.keys.length === 1 ? 'key' : 'keys'}`, `${data.keys.length - invalid} valid`];
    if (invalid) {
      parts.push(`${invalid} invalid`);
    }
    resultText.text(`The JWK Set holds ${parts.join(' · ')}. The parsing results are below.`);
    showResult(resultButton, invalid === 0);
    setWarning.toggleClass('hidden', !secret);
    if (data.publicSet) {
      publicSetText.text(data.publicSet);
      unhide(publicSet);
    } else {
      hide(publicSet);
    }
    data.keys.forEach(function (key, i) {
      let el = renderSetKey(key, i);
      if (i === 0) {
        el.prop('open', true);
      }
      inspectKeys.append(el);
    });
  }

  function complete(jqXHR, status) {
    inspectKeys.empty();
    hide(publicSet);
    hide(setWarning);
    switch (jqXHR.status) {
      case 200:
        let data = jqXHR.responseJSON.data;
        if (data.set) {
          showSet(data);
        } else {
          resultText.text('The JWK is valid. The parsing results are below.');
          showResult(resultButton, true);
          inspectKeys.append(renderKey(data.keys[0]));
        }
        break;
      default:
        let message = jqXHR.responseJSON?.data?.message;
        resultText.text(`The input is invalid. ${message}`);
        showResult(resultButton, false);
    }
    unhide(inspectResults);
    scroll(inspectResults);
  }

  jwkInspectButton.on('click', function () {
    let data = {
      jwk: jwkInput.val(),
    };
    callTool('inspect', data, complete, jwkInspectButton);
  });
});
