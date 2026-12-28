/* Контур GX v1.0.2 — лендинг: обвязка вокруг Parallax Studio (stage.js). */
(function () {
  'use strict';

  var root = document.querySelector('[data-ps]');
  var PS = window.ParallaxStudio;
  var navLinks = Array.prototype.slice.call(document.querySelectorAll('.topnav [data-go]'));
  var bar = document.querySelector('.top-progress i');
  var wxPath = document.querySelector('.wx-path');
  var wxLen = 0;

  /* Декоративный журнал запросов Щита (демо-домены из .example, не реальные логи). */
  function buildRequests() {
    var track = document.getElementById('req-track');
    if (!track) return;
    var rows = [
      ['ads.example', 'blocked'], ['tracker.example', 'blocked'], ['fonts.example', 'ok'],
      ['metrics.example', 'blocked'], ['pixel.example', 'blocked'], ['api.example', 'ok'],
      ['cdn-ads.example', 'blocked'], ['stats.example', 'blocked'], ['video.example', 'ok'],
      ['promo.example', 'blocked'], ['beacon.example', 'blocked'], ['img.example', 'ok'],
      ['banner.example', 'blocked'], ['collect.example', 'blocked'], ['cdn.example', 'ok'],
      ['popup.example', 'blocked']
    ];
    var frag = document.createDocumentFragment();
    rows.concat(rows).forEach(function (row) {
      var item = document.createElement('div');
      item.className = 'req-row';
      var host = document.createElement('span');
      host.textContent = row[0];
      var tag = document.createElement(row[1] === 'blocked' ? 'em' : 'i');
      tag.textContent = row[1] === 'blocked' ? 'блок' : 'ок';
      item.appendChild(host);
      item.appendChild(tag);
      frag.appendChild(item);
    });
    track.appendChild(frag);
  }

  /* Декоративная колонка «шифротекста» в сцене Криптосейфа. */
  function buildCipher() {
    var track = document.getElementById('cipher-track');
    if (!track) return;
    var seed = 20260102;
    function rnd() {
      seed = (seed * 1664525 + 1013904223) >>> 0;
      return seed / 4294967296;
    }
    function group() {
      var s = '';
      for (var i = 0; i < 4; i++) s += '0123456789abcdef'[Math.floor(rnd() * 16)];
      return s;
    }
    var lines = [];
    for (var n = 0; n < 58; n++) {
      lines.push(group() + ' ' + group() + ' ' + group() + ' ' + group() + ' ' + group() + ' ' + group());
    }
    track.textContent = lines.join('\n');
  }

  buildRequests();
  buildCipher();

  var story = null;
  var pendingFocus = null;
  function focusHeading(heading) {
    if (!heading) return;
    heading.setAttribute('tabindex', '-1');
    heading.focus({ preventScroll: true });
  }
  if (root && PS && PS.mount) {
    if (wxPath && wxPath.getTotalLength) {
      try {
        wxLen = wxPath.getTotalLength();
        wxPath.style.strokeDasharray = wxLen.toFixed(1) + ' ' + wxLen.toFixed(1);
      } catch (e) {
        wxLen = 0;
      }
    }

    story = PS.mount(root, {
      /* Панели выезжают слева, как боковая панель браузера. */
      cuts: {
        panel: function (o) {
          return 'inset(0 0 0 ' + (100 * (1 - o.k)).toFixed(3) + '%)';
        }
      },
      render: function (s) {
        if (bar) bar.style.transform = 'scaleX(' + (s.p || 0).toFixed(5) + ')';
        if (wxLen && s.scene && s.scene.id === 'weather') {
          wxPath.style.strokeDashoffset = ((1 - s.phase) * wxLen).toFixed(3);
        }
      },
      change: function (index, scene) {
        var id = scene && scene.id;
        navLinks.forEach(function (a) {
          if (a.getAttribute('data-go') === id) a.setAttribute('aria-current', 'location');
          else a.removeAttribute('aria-current');
        });
        if (pendingFocus && pendingFocus.scene === scene) {
          focusHeading(pendingFocus.heading);
          pendingFocus = null;
        }
      }
    });
  }

  /* Переходы по сценам: topbar, бренд, hash-ссылка в герое, skip-link. */
  document.addEventListener('click', function (e) {
    var link = e.target && e.target.closest ? e.target.closest('a[data-go]') : null;
    if (!link || !story) return;
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    var id = link.getAttribute('data-go');
    var isSkip = link.classList.contains('skip-link');
    if (!story.go(id, isSkip ? 'instant' : undefined)) return;
    e.preventDefault();
    if (isSkip) {
      var heading = document.getElementById('t-install');
      var sceneEl = heading && heading.closest('.ps-scene');
      if (!heading || !sceneEl) return;
      /* В сценарном режиме сцена становится доступной только после перехода:
         ждём события change движка, иначе inert не даст поставить фокус. */
      if (root.classList.contains('ps-still') || root.dataset.psActive === sceneEl.id) focusHeading(heading);
      else pendingFocus = { scene: sceneEl, heading: heading };
    }
  });

  function jumpFromHash(instant) {
    if (!story || !location.hash || location.hash.length < 2) return;
    var id = location.hash.slice(1);
    try { id = decodeURIComponent(id); } catch (e) { return; }
    var scene = document.getElementById(id);
    if (!scene || !root.contains(scene) || !scene.classList.contains('ps-scene')) return;
    story.go(id, instant ? 'instant' : 'smooth');
  }
  jumpFromHash(true);

  /* Копирование SHA-256 и команды certutil: clipboard API + честный fallback. */
  var copyStatus = document.getElementById('copy-status');

  function fallbackCopy(text) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '-1000px';
    ta.style.left = '0';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    ta.setSelectionRange(0, ta.value.length);
    var ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    document.body.removeChild(ta);
    return ok;
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText && window.isSecureContext) {
      return navigator.clipboard.writeText(text).then(function () { return true; }, function () { return fallbackCopy(text); });
    }
    return Promise.resolve(fallbackCopy(text));
  }

  Array.prototype.forEach.call(document.querySelectorAll('button[data-copy]'), function (btn) {
    var timer = 0;
    var label = btn.getAttribute('data-label') || btn.textContent;
    btn.addEventListener('click', function () {
      var src = document.getElementById(btn.getAttribute('data-copy'));
      if (!src) return;
      var text = src.textContent.trim();
      copyText(text).then(function (ok) {
        if (timer) clearTimeout(timer);
        btn.classList.toggle('is-ok', ok);
        btn.textContent = ok ? 'Скопировано ✓' : 'Не вышло — выделите вручную';
        if (copyStatus) {
          copyStatus.textContent = ok
            ? 'Скопировано в буфер обмена: ' + text
            : 'Не удалось скопировать автоматически. Выделите значение и скопируйте вручную.';
        }
        timer = setTimeout(function () {
          btn.textContent = label;
          btn.classList.remove('is-ok');
        }, 1900);
      });
    });
  });
})();
