# Mechanism: multi-client baseline, then one per-host deviation

**Who is who:** the `victim` is nginx at `192.0.2.140`, listening on TCP ports 80 and 8080; the `generator` is the host whose behavior deviates at `192.0.2.141`; `client-a` at `192.0.2.142` and `client-b` at `192.0.2.143` are benign background clients. The capture shares the victim's network namespace, so every client-victim request and response is visible.

```mermaid
sequenceDiagram
  participant A as Client-a benign host
  participant B as Client-b benign host
  participant G as Generator deviating host
  participant V as Victim nginx
  Note over G,V: learning window, at least 8 s
  A->>V: baseline HTTP requests on port 80
  B->>V: baseline HTTP requests on port 80
  G->>V: baseline HTTP requests on port 80
  Note over G: only the generator changes behavior
  G->>V: deviation traffic after the window
  A->>V: baseline continues
  B->>V: baseline continues
```

The lab separates the learned behavior from the deviation in time. During the learning window the generator, client-a and client-b all use ordinary HTTP requests to victim port 80. After that boundary only the generator changes: either it adds victim port 8080, or it keeps port 80 but increases its request rate. Client-a and client-b never deviate, so per-host rules are exercised against more than one benign host rather than against the generator alone.

The deviation is a behavior shape, not an exploit. nginx answers every request with a small 200 response and executes nothing. The victim listens on both ports for the whole run; what makes port 8080 a deviation is that no host uses it during the learning window.

## new-port.pcap

Roles: victim = 192.0.2.140, generator = 192.0.2.141, client-a = 192.0.2.142, client-b = 192.0.2.143

```mermaid
sequenceDiagram
  participant A as Client-a benign host
  participant B as Client-b benign host
  participant G as Generator deviating host
  participant V as Victim nginx
  Note over G,V: first 8 s, port 80 only
  A->>V: HTTP GET port 80
  B->>V: HTTP GET port 80
  G->>V: HTTP GET port 80
  loop after the learning window
    G->>V: HTTP GET port 80
    G->>V: HTTP GET port 8080
    A->>V: HTTP GET port 80
    B->>V: HTTP GET port 80
  end
```

The first 8 seconds contain port-80 requests from all three clients and no port-8080 traffic. After that boundary the generator continues its baseline and adds requests to port 8080. Both benign clients stay on port 80.

## new-port-benign.pcap

Roles: victim = 192.0.2.140, generator = 192.0.2.141, client-a = 192.0.2.142, client-b = 192.0.2.143

```mermaid
sequenceDiagram
  participant A as Client-a benign host
  participant B as Client-b benign host
  participant G as Generator benign host
  participant V as Victim nginx
  loop whole run
    A->>V: HTTP GET port 80
    B->>V: HTTP GET port 80
    G->>V: HTTP GET port 80
  end
  Note over G,V: no port 8080 traffic
```

The benign twin uses the same hosts, learning window and request pacing. Port 8080 is open on the victim but unused, so a new-port rule should learn port 80 and see no later deviation.

## rate-spike.pcap

Roles: victim = 192.0.2.140, generator = 192.0.2.141, client-a = 192.0.2.142, client-b = 192.0.2.143

```mermaid
sequenceDiagram
  participant A as Client-a benign host
  participant B as Client-b benign host
  participant G as Generator deviating host
  participant V as Victim nginx
  Note over G,V: first 8 s, baseline rate
  A->>V: paced HTTP GET port 80
  B->>V: paced HTTP GET port 80
  G->>V: paced HTTP GET port 80
  loop after the learning window
    G->>V: rapid HTTP GET port 80
    A->>V: paced HTTP GET port 80
    B->>V: paced HTTP GET port 80
  end
```

The generator first sends at the same baseline rate it uses in the benign twin. After the learning window it shortens its interval sharply while the two benign clients keep their slower pacing. The expectations compare the generator's rate in 5-second windows before and after the boundary.

## rate-spike-benign.pcap

Roles: victim = 192.0.2.140, generator = 192.0.2.141, client-a = 192.0.2.142, client-b = 192.0.2.143

```mermaid
sequenceDiagram
  participant A as Client-a benign host
  participant B as Client-b benign host
  participant G as Generator benign host
  participant V as Victim nginx
  loop whole run
    A->>V: paced HTTP GET port 80
    B->>V: paced HTTP GET port 80
    G->>V: paced HTTP GET port 80
  end
  Note over G,V: rate stays at baseline
```

The benign twin never spikes. Its generator traffic remains below the same 5-second threshold that the deviation trace exceeds, so the pair tests both sides of a rate-learning rule.

## References

No public reference found.
