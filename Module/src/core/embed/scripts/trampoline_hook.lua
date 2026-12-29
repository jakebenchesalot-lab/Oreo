local active = setmetatable({}, { __mode = "k" })
local function trampoline_hook(target, hook)
    if type(target) ~= "function" then
        error("trampoline_hook expects a function as target", 2)
    end
    if type(hook) ~= "function" then
        error("trampoline_hook expects a function as hook", 2)
    end
    if target == hook then
        error("trampoline_hook: target and hook must be different functions", 2)
    end
    local old
    local function wrapper(...)
        local co = coroutine.running()
        if active[co] then
            return old(...)
        end
        active[co] = true
        local res = table.pack(pcall(hook, ...))
        active[co] = nil
        if not res[1] then
            error(res[2], 0)
        end
        return table.unpack(res, 2, res.n)
    end
    old = hookfunction(target, wrapper)
    return old
end
local genv = getgenv and getgenv() or _G
genv.trampoline_hook = trampoline_hook
genv.trampolinehook = trampoline_hook
return trampoline_hook
