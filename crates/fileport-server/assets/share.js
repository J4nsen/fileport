// Progressive enhancement for the share pages. Everything works without it.
(function () {
  "use strict";
  var root = document.documentElement;
  root.classList.add("js");

  // Show timestamps in the visitor's time zone and locale.
  document.querySelectorAll("time[datetime]").forEach(function (el) {
    var date = new Date(el.getAttribute("datetime"));
    if (isNaN(date)) return;
    try {
      el.textContent = date.toLocaleString(root.lang || undefined, {
        dateStyle: "medium",
        timeStyle: "short",
      });
    } catch (e) {
      /* keep the server-rendered text */
    }
  });

  // Copy buttons; without scripting the text can be selected by hand.
  document.querySelectorAll("[data-copy]").forEach(function (button) {
    var label = button.textContent;
    button.addEventListener("click", function () {
      if (!navigator.clipboard) return;
      navigator.clipboard.writeText(button.dataset.copy).then(function () {
        button.textContent = button.dataset.done;
        setTimeout(function () {
          button.textContent = label;
        }, 2000);
      });
    });
  });

  var form = document.getElementById("drop");
  if (!form) return;

  var zone = document.getElementById("zone");
  var input = document.getElementById("files");
  var list = document.getElementById("uploads");
  var text = form.dataset;
  var maxBytes = Number(text.max) || 0;
  var queue = [];
  var busy = false;

  function messageFor(code) {
    switch (code) {
      case "too_large":
        return text.tooLarge;
      case "quota":
        return text.quota;
      case "bad_name":
        return text.badName;
      case "busy":
      case "rate_limited":
        return text.busy;
      default:
        return text.failed;
    }
  }

  function addRow(file) {
    var li = document.createElement("li");
    var name = document.createElement("span");
    name.className = "fn";
    name.textContent = file.name;
    var status = document.createElement("span");
    status.className = "st";
    status.textContent = "0 %";
    var bar = document.createElement("progress");
    bar.max = 100;
    bar.value = 0;
    li.append(name, status, bar);
    list.append(li);
    return { li: li, name: name, status: status, bar: bar };
  }

  function finish(row, ok, label) {
    row.li.className = ok ? "ok" : "err";
    row.status.textContent = label;
  }

  function next() {
    if (busy) return;
    var job = queue.shift();
    if (!job) return;
    busy = true;
    var file = job.file;
    var row = job.row;
    var done = function (ok, label) {
      finish(row, ok, label);
      busy = false;
      next();
    };
    if (maxBytes && file.size > maxBytes) {
      done(false, text.tooLarge);
      return;
    }
    var xhr = new XMLHttpRequest();
    xhr.open("PUT", text.put + "/" + encodeURIComponent(file.name));
    xhr.upload.onprogress = function (e) {
      if (!e.lengthComputable) return;
      var pct = Math.floor((e.loaded / e.total) * 100);
      row.bar.value = pct;
      row.status.textContent = pct + " %";
    };
    xhr.onload = function () {
      if (xhr.status === 201) {
        var stored = xhr.getResponseHeader("X-Fileport-Name");
        if (stored) {
          try {
            row.name.textContent = decodeURIComponent(stored);
          } catch (e) {
            /* keep the original name */
          }
        }
        done(true, text.ok);
      } else {
        done(false, messageFor(xhr.getResponseHeader("X-Fileport-Error")));
      }
    };
    xhr.onerror = xhr.onabort = function () {
      done(false, text.failed);
    };
    xhr.send(file);
  }

  function enqueue(files) {
    Array.prototype.forEach.call(files, function (file) {
      queue.push({ file: file, row: addRow(file) });
    });
    next();
  }

  form.addEventListener("submit", function (e) {
    e.preventDefault();
  });
  input.addEventListener("change", function () {
    enqueue(input.files);
    input.value = "";
  });
  ["dragenter", "dragover"].forEach(function (type) {
    zone.addEventListener(type, function (e) {
      e.preventDefault();
      zone.classList.add("over");
    });
  });
  ["dragleave", "drop"].forEach(function (type) {
    zone.addEventListener(type, function (e) {
      e.preventDefault();
      zone.classList.remove("over");
    });
  });
  zone.addEventListener("drop", function (e) {
    if (e.dataTransfer && e.dataTransfer.files) enqueue(e.dataTransfer.files);
  });
})();
