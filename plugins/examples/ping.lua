-- animus.ping() round-trips an IOCTL_PING to the driver. Minimal smoke
-- test for the Lua host itself, not a real diagnostic tool.
if animus.ping() then
    animus.log("driver is up")
else
    animus.log("driver not responding - is Animus.sys loaded and started?")
end
