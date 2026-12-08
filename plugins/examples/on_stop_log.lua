-- Sets a software exec breakpoint-equivalent via a hw exec bp on the
-- given address, then logs every stop AnimusLuaHost sees from then on.
-- Edit ADDR before running - 0 will just arm on garbage.
local ADDR = 0x0

if not animus.set_breakpoint(0, 0, "exec", "1", ADDR) then
    animus.log("set_breakpoint failed - bad slot/address, or no driver")
    return
end

animus.on_stop(function(reason, rip, cr3)
    animus.log(string.format("stop: reason=%d rip=%s cr3=%s", reason, rip, cr3))
end)

animus.log("armed - waiting for stops")
