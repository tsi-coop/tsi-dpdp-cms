// Load consents given before the Act (s.5(2)). The page sends the file to the CMS in small batches, so it must stay
// open while loading. Loading the same file again is safe: people the CMS already holds are skipped.
(function () {
    var BATCH = 50;
    var COLUMNS = ['customer_id', 'purpose_id', 'consent_date', 'language', 'is_child'];
    var SAMPLE = COLUMNS.join(',') + '\nCUS1001,order_updates,2024-03-15,en,\nCUS1001,offers,2024-03-15,en,\nCUS1002,order_updates,2023-11-02,ta,yes\n';

    var openButton = document.getElementById('earlier-open-btn');
    if (!openButton || localStorage.getItem('role') !== 'DPO') return;
    openButton.classList.remove('hidden');

    function byId(id) { return document.getElementById('earlier-' + id); }
    var panel = byId('panel'), policy = byId('policy'), file = byId('file'), check = byId('check-btn'), load = byId('load-btn');
    var people = [], problems = [], busy = false;

    function api(url, body) {
        body.fiduciary_id = localStorage.getItem('fiduciary_id');
        return fetch(url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + localStorage.getItem('authToken') },
            body: JSON.stringify(body)
        }).then(function (r) {
            return r.json().then(function (data) {
                if (!r.ok) throw new Error(data.message || ('Request failed (' + r.status + ')'));
                return data;
            });
        });
    }

    // Comma-separated values with optional double quotes.
    function parseCsv(text) {
        var rows = [], row = [], cell = '', quoted = false;
        text = text.replace(/^﻿/, '');
        for (var i = 0; i < text.length; i++) {
            var c = text[i];
            if (quoted) {
                if (c !== '"') cell += c;
                else if (text[i + 1] === '"') { cell += '"'; i++; }
                else quoted = false;
            } else if (c === '"') quoted = true;
            else if (c === ',') { row.push(cell); cell = ''; }
            else if (c === '\n') { row.push(cell); rows.push(row); row = []; cell = ''; }
            else if (c !== '\r') cell += c;
        }
        if (cell !== '' || row.length) { row.push(cell); rows.push(row); }
        return rows;
    }

    // One entry per customer, however many lines the file gives them.
    function group(rows) {
        var head = (rows.shift() || []).map(function (h) { return h.trim().toLowerCase(); });
        COLUMNS.slice(0, 3).forEach(function (name) {
            if (head.indexOf(name) < 0) throw new Error('The first line must name the columns. "' + name + '" is missing.');
        });
        var byCustomer = new Map(), bad = [];
        rows.forEach(function (row, n) {
            if (row.every(function (v) { return !v.trim(); })) return;
            var get = function (name) { var i = head.indexOf(name); return i < 0 ? '' : (row[i] || '').trim(); };
            var id = get('customer_id'), language = get('language').toLowerCase() || 'en', child = get('is_child').toLowerCase();
            if (!id) { bad.push({ customer_id: '', reason: 'line ' + (n + 2) + ': customer_id is missing' }); return; }
            var person = byCustomer.get(id);
            if (!person) byCustomer.set(id, person = { customer_id: id, language: language, is_child: false, purposes: [] });
            if (person.language !== language) person.conflict = 'the lines give different languages';
            if (['yes', 'true', '1'].indexOf(child) >= 0) person.is_child = true;
            else if (['', 'no', 'false', '0'].indexOf(child) < 0) person.conflict = 'line ' + (n + 2) + ': is_child must be yes or blank';
            person.purposes.push({ purpose_id: get('purpose_id'), consent_date: get('consent_date') });
        });
        var good = [];
        byCustomer.forEach(function (p) {
            if (p.conflict) bad.push({ customer_id: p.customer_id, reason: p.conflict });
            else good.push(p);
        });
        return { people: good, bad: bad };
    }

    function download(name, text) {
        var a = document.createElement('a');
        a.href = URL.createObjectURL(new Blob([text], { type: 'text/csv' }));
        a.download = name;
        a.click();
        URL.revokeObjectURL(a.href);
    }

    // A value starting like a formula must not run when the list is opened in a spreadsheet.
    function csvCell(v) {
        v = String(v == null ? '' : v);
        if (/^[=+\-@\t\r]/.test(v)) v = "'" + v;
        return '"' + v.replace(/"/g, '""') + '"';
    }

    function say(text, isError) {
        var m = byId('message');
        m.textContent = text;
        m.className = 'text-sm font-medium ' + (isError ? 'text-red-600' : 'text-slate-700');
    }

    function reset() {
        people = []; problems = [];
        load.classList.add('hidden');
        byId('list-btn').classList.add('hidden');
        say('');
    }

    function setBusy(on) {
        busy = on;
        [policy, file, check, load, byId('close-btn')].forEach(function (e) { e.disabled = on; });
    }

    function run(list, dryRun, onProgress) {
        var loadId = Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 10);
        var name = file.files[0] ? file.files[0].name : '';
        var results = [], done = 0;
        function next() {
            if (done >= list.length) return Promise.resolve(results);
            var batch = list.slice(done, done + BATCH);
            return api('/api/v1/consent', {
                _func: 'load_earlier_consents', policy_id: policy.value, load_id: loadId, file_name: name, dry_run: dryRun, people: batch
            }).then(function (data) {
                results = results.concat(data.results);
                done += batch.length;
                onProgress(done, list.length);
                return next();
            });
        }
        return next();
    }

    function count(results, status) { return results.filter(function (r) { return r.status === status; }).length; }

    check.addEventListener('click', function () {
        reset();
        if (!policy.value) { say('Choose a policy.', true); return; }
        if (!file.files[0]) { say('Choose a CSV file.', true); return; }
        setBusy(true);
        say('Reading the file...');
        file.files[0].text().then(function (text) {
            var parsed = group(parseCsv(text));
            if (!parsed.people.length && !parsed.bad.length) throw new Error('The file has no rows.');
            return run(parsed.people, true, function (n, all) { say('Checked ' + n + ' of ' + all + ' people...'); }).then(function (results) {
                var ready = new Set(results.filter(function (r) { return r.status === 'READY'; }).map(function (r) { return r.customer_id; }));
                var held = new Set(results.filter(function (r) { return r.status === 'SKIPPED'; }).map(function (r) { return r.customer_id; }));
                problems = parsed.bad.map(function (b) { return { customer_id: b.customer_id, status: 'FAILED', reason: b.reason }; })
                    .concat(results.filter(function (r) { return r.status !== 'READY'; }));
                // People already held are sent again on Load: that finishes any notice an earlier load did not send.
                people = parsed.people.filter(function (p) { return ready.has(p.customer_id) || held.has(p.customer_id); });
                say('Good: ' + ready.size + '    Skipped: ' + count(problems, 'SKIPPED') + '    Errors: ' + count(problems, 'FAILED') + '. Nothing has been changed.');
                if (problems.length) byId('list-btn').classList.remove('hidden');
                if (people.length) {
                    load.textContent = ready.size ? 'Load ' + ready.size + ' people' : 'Send any missing notices';
                    load.classList.remove('hidden');
                }
            });
        }).catch(function (e) { say(e.message, true); }).then(function () { setBusy(false); });
    });

    load.addEventListener('click', function () {
        if (!confirm('Load these consents and send each person the notice? Loaded records cannot be deleted.')) return;
        setBusy(true);
        var bar = byId('progress');
        bar.classList.remove('hidden');
        bar.value = 0;
        run(people, false, function (n, all) { bar.max = all; bar.value = n; say('Loading ' + n + ' of ' + all + '. Keep this page open.'); }).then(function (results) {
            var unsent = results.filter(function (r) { return r.status === 'LOADED' && r.reason; });
            problems = problems.filter(function (p) { return p.status === 'FAILED'; })
                .concat(results.filter(function (r) { return r.status !== 'LOADED'; }), unsent);
            load.classList.add('hidden');
            say('Loaded: ' + count(results, 'LOADED') + '    Skipped: ' + count(problems, 'SKIPPED') + '    Errors: ' + count(problems, 'FAILED') + '.');
            byId('list-btn').classList.toggle('hidden', !problems.length);
        }).catch(function (e) {
            say('Stopped: ' + e.message + ' Check the same file again and load it. People already loaded will be skipped.', true);
        }).then(function () {
            bar.classList.add('hidden');
            setBusy(false);
            pastLoads();
            if (window.loadRecentPrincipals) window.loadRecentPrincipals();
        });
    });

    byId('list-btn').addEventListener('click', function () {
        download('earlier-consents-not-loaded.csv', 'customer_id,status,reason\n' + problems.map(function (r) {
            return [r.customer_id, r.status, r.reason].map(csvCell).join(',');
        }).join('\n') + '\n');
    });
    byId('sample-btn').addEventListener('click', function () { download('earlier-consents-sample.csv', SAMPLE); });
    policy.addEventListener('change', reset);
    file.addEventListener('change', reset);

    function pastLoads() {
        api('/api/v1/consent', { _func: 'list_earlier_consent_loads' }).then(function (list) {
            var body = byId('loads');
            body.textContent = '';
            if (!list.length) list = [{ file_name: 'Nothing loaded yet.' }];
            list.forEach(function (l) {
                var tr = document.createElement('tr');
                [l.loaded_at ? new Date(l.loaded_at).toLocaleString() : '', l.file_name, l.loaded == null ? '' : l.loaded].forEach(function (v) {
                    var td = document.createElement('td');
                    td.className = 'px-4 py-2';
                    td.textContent = v;
                    tr.appendChild(td);
                });
                body.appendChild(tr);
            });
        }).catch(function (e) { say(e.message, true); });
    }

    openButton.addEventListener('click', function () {
        panel.classList.remove('hidden');
        reset();
        pastLoads();
        api('/api/v1/policy', { _func: 'list_policies', status: 'ACTIVE', search: '', fiduciary_id_filter: localStorage.getItem('fiduciary_id'), limit: 100 }).then(function (list) {
            var chosen = policy.value;
            policy.textContent = '';
            policy.add(new Option('Select policy', ''));
            list.forEach(function (p) { var id = p.policy_id || p.id; policy.add(new Option(id + ' (v' + p.version + ')', id)); });
            policy.value = chosen;
        }).catch(function (e) { say(e.message, true); });
    });
    byId('close-btn').addEventListener('click', function () { panel.classList.add('hidden'); });
    window.addEventListener('beforeunload', function (e) { if (busy) { e.preventDefault(); e.returnValue = ''; } });
})();
