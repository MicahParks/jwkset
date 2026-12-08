function hide(j) {
  j.addClass('hidden');
}

function unhide(j) {
  j.removeClass('hidden');
}

$(function () {
  let mobileMenuButton = $('#mobile-menu-button');
  let mobileMenuIcon = $('#mobile-menu-icon');
  let mobileMenu = $('#mobile-menu');
  mobileMenuButton.on('click', function () {
    mobileMenuIcon.toggleClass('fa-bars fa-x');
    mobileMenu.toggleClass('hidden');
  });
});

// https://stackoverflow.com/a/6677069/14797322
function scroll(e) {
  $([document.documentElement, document.body]).animate({
    scrollTop: e.offset().top
  }, 500);
}

let toolWorker;
let toolCallID = 0;
const toolCalls = new Map();

function toolStart() {
  if (toolWorker) {
    return;
  }
  toolWorker = new Worker('/js/worker.js');
  toolWorker.onmessage = function (e) {
    const done = toolCalls.get(e.data.id);
    toolCalls.delete(e.data.id);
    done(e.data.status, e.data.data);
  };
  toolWorker.onerror = function () {
    toolWorker.terminate();
    toolWorker = undefined;
    for (const done of toolCalls.values()) {
      done(500, {message: 'The browser failed to start the tools.'});
    }
    toolCalls.clear();
  };
  toolWorker.postMessage({url: wasmURL});
}

function callTool(fn, data, complete, button) {
  toolStart();
  let icon = button.find('i');
  let iconClass = icon.attr('class');
  button.prop('disabled', true);
  icon.attr('class', 'fa-solid fa-spinner fa-spin fa-lg');
  const id = ++toolCallID;
  toolCalls.set(id, function (status, data) {
    button.prop('disabled', false);
    icon.attr('class', iconClass);
    complete({status: status, responseJSON: {data: data}});
  });
  toolWorker.postMessage({id: id, fn: fn, data: data});
}
