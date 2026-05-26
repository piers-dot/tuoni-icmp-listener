# Commands

The `piersdot-commands-icmp` plugin provides sleep control commands for ICMP agents. These are server-side only — they set JVM system properties that the ICMP listener reads, rather than sending commands to the agent.

## sleep

Change the agent's ICMP beacon interval.

```
sleep 30          # 30 second interval
sleep 10 5        # 10-15 seconds (10s base + 5s random jitter)
```

The sleep value is communicated to the listener via the JVM system property `icmp.beacon.update.<agent-guid>`. The listener picks up the change on the next beacon cycle and adjusts the expected beacon timing.

## sleep-until

Pause beacons until a specific time.

```
sleep-until 2025-06-01T09:00:00Z    # ISO 8601 format
sleep-until 1748772000               # UNIX timestamp
```

The agent will stop beaconing until the specified time, then resume at its previous interval.

## Cross-Plugin IPC

The command plugin (`piersdot.commands.icmp`) and listener plugin (`piersdot.listener.agent-reverse-icmp`) run in separate PF4J classloaders. They communicate via JVM system properties (`icmp.beacon.update.*`), which are the simplest mechanism that works across classloader boundaries.

## Note on Native Commands

Standard commands like `die`, `cd`, `ls`, `ps`, and `exec` are handled by the agent itself (through whatever agent type is running — COM, DEF, or Mac). The ICMP listener just transports these commands transparently. Only sleep control is ICMP-specific because it affects the beacon timing rather than the agent process.
