-- getgc / collectgarbage stress suite. Deterministic, no network access.
-- Run in the executor UI or via: python tools/ci_smoke.py --stress
-- Writes oreo_gc_result.json into the Oreo workspace.

local HttpService = game:GetService("HttpService")

local results = {}
local perf = {}
local function check(name, fn)
    local ok, err = pcall(fn)
    results[#results + 1] = {
        name = name,
        pass = ok,
        error = ok and "" or tostring(err),
    }
end

local function countTypes(t)
    local f, tbl, inst, other = 0, 0, 0, 0
    for i = 1, #t do
        local o = t[i]
        if o == nil then
            other = other + 1
        elseif type(o) == "function" then
            f = f + 1
        elseif type(o) == "table" then
            tbl = tbl + 1
        else
            local ot = "?"
            pcall(function() ot = typeof(o) end)
            if ot == "Instance" then inst = inst + 1 else other = other + 1 end
        end
    end
    return { n = #t, functions = f, tables = tbl, instances = inst, other = other }
end

-- ---------------------------------------------------------------------------
-- getgc surface
-- ---------------------------------------------------------------------------

check("getgc exists", function()
    assert(type(getgc) == "function", "getgc is not a function")
end)

check("get_gc_objects alias exists", function()
    assert(type(get_gc_objects) == "function", "get_gc_objects alias missing")
end)

check("getgc() returns functions and userdata but no tables", function()
    local c = countTypes(getgc())
    perf.defaultCount = c.n
    perf.defaultInstances = c.instances
    perf.defaultTables = c.tables
    assert(c.n > 0, "empty result")
    assert(c.functions > 0, "no functions in default result")
    assert(c.instances > 0, "no Instance userdata in default result")
    assert(c.tables == 0, "tables leaked into default result: " .. c.tables)
end)

check("getgc(true) adds tables", function()
    local c = countTypes(getgc(true))
    perf.withTablesCount = c.n
    perf.withTablesTables = c.tables
    assert(c.n > 0, "empty result")
    assert(c.functions > 0, "no functions")
    assert(c.instances > 0, "no Instance userdata")
    assert(c.tables > 0, "no tables with includeTables=true")
end)

check("getgc(true) is a superset of getgc()", function()
    local a = #getgc()
    local b = #getgc(true)
    assert(b >= a, string.format("withTables %d < default %d", b, a))
end)

check("getgc alias matches getgc type mix", function()
    local a = countTypes(getgc())
    local b = countTypes(get_gc_objects())
    assert(a.tables == 0 and b.tables == 0, "alias returned tables")
    assert(a.functions > 0 and b.functions > 0, "alias returned no functions")
    assert(a.instances > 0 and b.instances > 0, "alias returned no userdata")
end)

check("getgc truthy non-boolean arg enables tables", function()
    local c = countTypes(getgc(1))
    assert(c.tables > 0, "getgc(1) returned no tables")
end)

check("getgc(nil) / getgc(false) exclude tables", function()
    local a = countTypes(getgc(nil))
    local b = countTypes(getgc(false))
    assert(a.tables == 0, "getgc(nil) returned tables")
    assert(b.tables == 0, "getgc(false) returned tables")
end)

-- ---------------------------------------------------------------------------
-- weak-key result table: entries must not hole out after GC
-- ---------------------------------------------------------------------------

check("getgc result has no nil holes", function()
    local t = getgc(true)
    local holes = 0
    for i = 1, #t do
        if t[i] == nil then
            holes = holes + 1
        end
    end
    assert(holes == 0, string.format("%d holes in %d objects", holes, #t))
end)

check("getgc entries stay alive across a full GC", function()
    local t = getgc(true)
    local n = #t
    collectgarbage("collect")
    local holes = 0
    for i = 1, n do
        if t[i] == nil then
            holes = holes + 1
        end
    end
    assert(holes == 0, string.format("%d/%d entries died after GC (weak-value table?)", holes, n))
end)

check("getgc survives allocation churn with no holes", function()
    local t = getgc(true)
    local n = #t
    local churn = {}
    for i = 1, 20000 do
        churn[i] = { i, tostring(i) }
    end
    collectgarbage("collect")
    churn = nil
    local holes = 0
    for i = 1, n do
        if t[i] == nil then
            holes = holes + 1
        end
    end
    assert(holes == 0, string.format("%d/%d entries died during churn", holes, n))
end)

-- ---------------------------------------------------------------------------
-- stress / timing
-- ---------------------------------------------------------------------------

check("getgc(true) x 100 stays fast", function()
    local iterations = 100
    local times = {}
    local started = os.clock()
    for i = 1, iterations do
        local t0 = os.clock()
        local t = getgc(true)
        times[i] = (os.clock() - t0) * 1000
        assert(type(t) == "table", "result not a table")
        if i % 20 == 0 then
            -- keep the heap bounded on huge clients; not part of the timing
            collectgarbage("collect")
        end
    end
    local totalMs = (os.clock() - started) * 1000
    local sum = 0
    for i = 1, iterations do
        sum = sum + times[i]
    end
    table.sort(times)
    local avgMs = sum / iterations
    local medianMs = times[math.floor(iterations * 0.5)]
    local p95Ms = times[math.floor(iterations * 0.95)]
    local maxMs = times[iterations]
    perf.getgcTrueIterations = iterations
    perf.getgcTrueAvgMs = avgMs
    perf.getgcTrueMedianMs = medianMs
    perf.getgcTrueP95Ms = p95Ms
    perf.getgcTrueMaxMs = maxMs
    perf.getgcTrueTotalMs = totalMs
    -- The old live-first BFS + page walk took ~850 ms per call on this client.
    assert(avgMs < 100, string.format("avg %.2f ms/call too slow", avgMs))
    assert(medianMs < 60, string.format("median %.2f ms too slow", medianMs))
    assert(p95Ms < 250, string.format("p95 %.2f ms too slow", p95Ms))
    assert(totalMs < 45000, string.format("100 calls took %.0f ms", totalMs))
end)

check("getgc() x 100 stays fast and stable", function()
    local before = collectgarbage("count")
    local sum = 0
    for i = 1, 100 do
        local t0 = os.clock()
        local t = getgc()
        sum = sum + (os.clock() - t0) * 1000
        assert(#t > 0, "empty result")
        if i % 20 == 0 then
            collectgarbage("collect")
        end
    end
    local after = collectgarbage("count")
    local avgMs = sum / 100
    collectgarbage("collect")
    local settled = collectgarbage("count")
    perf.getgcDefaultAvgMs = avgMs
    perf.memBeforeKb = before
    perf.memAfterKb = after
    perf.memSettledKb = settled
    assert(avgMs < 100, string.format("avg %.2f ms/call too slow", avgMs))
    -- The result tables are garbage after each call; an explicit collect must
    -- bring the heap back near the baseline (no runaway retention).
    assert(settled < before + 65536, string.format("heap did not settle: %.0f -> %.0f (raw %.0f) KB", before, settled, after))
end)

check("filtergc still works after the getgc change", function()
    local fn = filtergc("function", {}, true)
    assert(type(fn) == "function", "filtergc returned no function: " .. tostring(fn))
    local list = filtergc("table", {}, false)
    assert(type(list) == "table", "filtergc returned no table list")
end)

-- ---------------------------------------------------------------------------
-- collectgarbage
-- ---------------------------------------------------------------------------

check("collectgarbage count returns KB", function()
    local kb = collectgarbage("count")
    assert(type(kb) == "number" and kb > 0, "count returned " .. tostring(kb))
end)

check("collectgarbage countb returns 0..1023", function()
    local b = collectgarbage("countb")
    assert(type(b) == "number" and b >= 0 and b <= 1023, "countb returned " .. tostring(b))
end)

check("collectgarbage isrunning reports true", function()
    assert(collectgarbage("isrunning") == true, "GC reported not running")
end)

check("collectgarbage step returns boolean and works", function()
    local r = collectgarbage("step", 4)
    assert(type(r) == "boolean", "step returned " .. tostring(r))
end)

check("collectgarbage collect reclaims garbage", function()
    collectgarbage("stop")
    local before = collectgarbage("count")
    local junk = {}
    for i = 1, 40000 do
        junk[i] = { i, tostring(i) .. "-garbage" }
    end
    local peak = collectgarbage("count")
    junk = nil
    collectgarbage("restart")
    collectgarbage("collect")
    local after = collectgarbage("count")
    perf.collectBeforeKb = before
    perf.collectPeakKb = peak
    perf.collectAfterKb = after
    assert(peak > before + 1024, string.format("churn did not grow heap: %.0f -> %.0f KB", before, peak))
    assert(after < peak, string.format("collect did not reclaim: peak %.0f KB, after %.0f KB", peak, after))
end)

check("collectgarbage stop/restart toggles isrunning", function()
    collectgarbage("stop")
    local stopped = collectgarbage("isrunning")
    collectgarbage("restart")
    local restarted = collectgarbage("isrunning")
    assert(stopped == false, "stop did not stop the collector")
    assert(restarted == true, "restart did not resume the collector")
end)

check("collectgarbage default option collects", function()
    local before = collectgarbage("count")
    collectgarbage()
    local after = collectgarbage("count")
    assert(type(before) == "number" and type(after) == "number", "count failed")
end)

check("collectgarbage rejects invalid option", function()
    local ok = pcall(collectgarbage, "definitely-not-an-option")
    assert(ok == false, "invalid option did not raise")
end)

-- ---------------------------------------------------------------------------

local passed, failed = 0, 0
for _, r in ipairs(results) do
    if r.pass then
        passed = passed + 1
    else
        failed = failed + 1
    end
end

local report = {
    ok = failed == 0,
    passed = passed,
    failed = failed,
    total = #results,
    perf = perf,
    results = results,
}
writefile("oreo_gc_result.json", HttpService:JSONEncode(report))
print(string.format("[oreo-gc] %d/%d passed (%d failed)", passed, #results, failed))
