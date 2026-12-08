-- Hooks one guest physical page read/execute-only (no write bit), then
-- logs every exit the driver records while the hook is live - the
-- write-attempt violation shows up here as just another exit with
-- whatever raw reason code the backend used, same as everything else
-- Drain_Exit_Trace ever returns. Edit GPA before running.
local GPA = 0x0

animus.exit_trace_enable(true)

if not animus.hook_page(GPA, "rx") then
    animus.log("hook_page failed - bad gpa, or no driver")
    return
end

animus.on_exit(function(tsc, rip, cr3, pid, core, vendor, reason)
    animus.log(string.format(
        "exit: core=%d vendor=%d reason=%d rip=%s cr3=%s pid=%s",
        core, vendor, reason, rip, cr3, pid))
end)

animus.log("hooked " .. string.format("0x%x", GPA) .. " rx - watching exits")
