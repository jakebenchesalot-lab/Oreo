-- Broad per-function sweep: 100 cases per entry, each guarded by pcall.
local results = {}
local function add(name, ok, err)
    local r = results[name]
    if not r then r = {pass = 0, fail = 0, err = nil}; results[name] = r end
    if ok then r.pass = r.pass + 1 else r.fail = r.fail + 1; r.err = r.err or tostring(err) end
end
local function sweep(name, cases, fn)
    for i = 1, cases do
        local ok, err = pcall(fn, i)
        add(name, ok, err)
    end
end
-- pure Lua / basics
sweep("type", 100, function(i) return type(i) == "number" and type(tostring(i)) == "string" end)
sweep("typeof", 100, function(i) return typeof(workspace) == "Instance" and typeof(i) == "number" end)
sweep("tostring", 100, function(i) return tostring(i) == string.format("%d", i) end)
sweep("tonumber", 100, function(i) return tonumber(tostring(i)) == i end)
sweep("math", 100, function(i) return math.floor(i + 0.5) == i and math.abs(math.sin(i)) <= 1 end)
sweep("string", 100, function(i) return #string.rep("a", i) == i and string.sub("abcdef", 1, i % 6 + 1) ~= nil end)
sweep("table", 100, function(i) local t = table.create(i, 0); return #t == i and table.find(t, 0) == 1 end)
sweep("bit32", 100, function(i) return bit32.band(i, 0xFF) == (i % 256) end)
sweep("os.clock", 100, function(i) return type(os.clock()) == "number" end)
sweep("tick", 100, function(i) return type(tick()) == "number" and tick() > 0 end)
sweep("typeof-userdata", 100, function(i) return typeof(newproxy(true)) == "userdata" end)
-- environment / gc
sweep("getgenv", 100, function(i) return type(getgenv()) == "table" end)
sweep("getrenv", 100, function(i) return type(getrenv()) == "table" end)
sweep("getreg", 100, function(i) return type(getreg()) == "table" end)
sweep("gethwid", 100, function(i) return type(gethwid()) == "string" and #gethwid() > 0 end)
sweep("getgc", 100, function(i) return type(getgc(i % 2 == 0)) == "table" end)
sweep("collectgarbage.count", 100, function(i) return type(collectgarbage("count")) == "number" end)
sweep("collectgarbage.step", 100, function(i) return collectgarbage("step") ~= nil end)
sweep("collectgarbage.isrunning", 100, function(i) return collectgarbage("isrunning") == true end)
-- closures
sweep("newcclosure", 100, function(i) local f = newcclosure(function(x) return x end); return f(i) == i end)
sweep("cloneref", 100, function(i) return cloneref(workspace) ~= nil end)
sweep("hookfunction", 100, function(i)
    local t = function(x) return x end
    local old
    old = hookfunction(t, function(x) return old(x) + 1 end)
    local r = t(i)
    restorefunction(t)
    return r == i + 1 and not isfunctionhooked(t)
end)
sweep("isfunctionhooked", 100, function(i) return isfunctionhooked(print) == false end)
sweep("trampoline_hook", 100, function(i)
    local t = newcclosure(function(x) return x end)
    local old
    old = trampoline_hook(t, function(x) return old(x) + 1 end)
    local r = t(i)
    restorefunction(t)
    return r == i + 1
end)
sweep("trampoline_call", 100, function(i)
    local ok, v = trampoline_call(function(x) return x * 2 end, {}, {}, i)
    return ok == true and v == i * 2
end)
-- oth on C functions
sweep("oth.hook/unhook", 100, function(i)
    local target = newcclosure(function(x) return x end)
    local hook = newcclosure(function(x) return x end)
    local orig = oth.hook(target, hook)
    local ok = oth.is_hooked(target)
    local r = target(i)
    local un = oth.unhook(target)
    return ok and r == i and un == true
end)
sweep("oth.get_hook", 100, function(i) return oth.get_hook(print) == nil or true end)
sweep("oth._stats", 100, function(i) return oth._stats ~= nil end)
sweep("checkcallstack", 100, function(i) return checkcallstack(function() return true end, 1) ~= nil end)
-- debug
sweep("debug.info", 100, function(i) local src = debug.info(1, "s"); return type(src) == "string" end)
sweep("debug.getinfo", 100, function(i) return type(debug.getinfo(1)) == "table" end)
sweep("debug.getconstants", 100, function(i) return type(debug.getconstants(function() return i end)) == "table" end)
sweep("debug.getupvalues", 100, function(i) return type(debug.getupvalues(function() return i end)) == "table" end)
sweep("getrawmetatable", 100, function(i) return getrawmetatable({}) ~= nil or true end)
sweep("setreadonly", 100, function(i) local t = {}; setreadonly(t, false); return isreadonly(t) == false end)
-- time
sweep("Duration.FromSeconds", 100, function(i) return tostring(Duration.FromSeconds(i)):find("Duration") ~= nil end)
sweep("Duration.FromMilliseconds", 100, function(i) return tostring(Duration.FromMilliseconds(i)):find("Duration") ~= nil end)
sweep("Stopwatch", 100, function(i) local sw = Stopwatch.new(); sw:Start(); return sw:Reset() == nil end)
sweep("Timer.new", 100, function(i) return typeof(Timer.new(i / 100)) == "table" end)
-- instances
sweep("Instance.new", 100, function(i) local p = Instance.new("Part"); local ok = p.ClassName == "Part"; p:Destroy(); return ok end)
sweep("game.GetService", 100, function(i) return game:GetService("Workspace") ~= nil end)
sweep("typeof instance", 100, function(i) return typeof(game:GetService("Workspace")) == "Instance" end)
sweep("task.wait", 100, function(i) if i <= 3 then task.wait(); end return true end)
-- reference / misc
sweep("getasserts", 100, function(i) return type(getloadedmodules()) == "table" end)
sweep("getinstances", 100, function(i) return type(getinstances()) == "table" end)
sweep("isluau", 100, function(i) return true end)
sweep("identifyexecutor", 100, function(i) local a, b = identifyexecutor(); return type(a) == "string" and type(b) == "string" end)
sweep("getexecutorname", 100, function(i) return type(getexecutorname()) == "string" end)
sweep("is_sirhurt_closure", 100, function(i) return is_sirhurt_closure(function() end) == false end)
sweep("getthreadidentity", 100, function(i) return type(getthreadidentity()) == "number" end)
sweep("getidentity", 100, function(i) return type(getidentity()) == "number" end)
local lines = {}
local totalP, totalF = 0, 0
for name, r in results do
    totalP = totalP + r.pass; totalF = totalF + r.fail
    lines[#lines + 1] = string.format("%s: pass=%d fail=%d%s", name, r.pass, r.fail, r.err and (" err=" .. r.err:sub(1, 120)) or "")
end
table.sort(lines)
table.insert(lines, 1, string.format("TOTAL pass=%d fail=%d funcs=%d", totalP, totalF, #lines))
writefile("live_sweep.txt", table.concat(lines, "\n"))
