# Home Assistant

With `HOME_ASSISTANT_URL` set in `site.env`, `ids-ha-push` posts the sensor's status to a Home Assistant webhook
every 5 minutes. Nothing is read back from Home Assistant, and it needs no Home Assistant token.

## The data

A JSON body like this:

```json
{"attention": 2, "alerts": 14, "unusual": 0, "devices": 31, "down_gb": 41.2, "up_gb": 3.9,
 "capture_days": 2.4, "status": "2 need a look: New device, Big upload", "busiest": "Living room TV (18.3 GB)"}
```

| Field | Meaning (last 24 hours) |
|---|---|
| `attention` | items on the console's "Needs attention" list |
| `alerts` | Suricata alerts rated high, medium or low |
| `unusual` | hours the learning model flagged |
| `devices` | devices seen |
| `down_gb`, `up_gb` | internet traffic |
| `capture_days` | how far back the full packet capture reaches |
| `status`, `busiest` | short text |

## Setting it up

1. In Home Assistant, make helpers for the numbers you want (**Settings → Devices & services → Helpers**):
   e.g. `input_number.ids_needs_attention` (0–999), `input_number.ids_alerts_24h` (0–1000000),
   `input_text.ids_status` (max 255).
2. Add an automation with a **webhook trigger** that fills them. Pick a long random webhook id. Keep the trigger
   local only:

   ```yaml
   alias: IDS status (from ids-pi)
   mode: restart
   triggers:
     - trigger: webhook
       webhook_id: ids-pi-REPLACE-WITH-A-LONG-RANDOM-ID
       allowed_methods: [POST]
       local_only: true
   actions:
     - action: input_number.set_value
       target: {entity_id: input_number.ids_needs_attention}
       data: {value: "{{ trigger.json.attention | float(0) }}"}
     - action: input_number.set_value
       target: {entity_id: input_number.ids_alerts_24h}
       data: {value: "{{ trigger.json.alerts | float(0) }}"}
     - action: input_text.set_value
       target: {entity_id: input_text.ids_status}
       data: {value: "{{ (trigger.json.status | string)[:250] }}"}
   ```

3. On the sensor, save the webhook id (it works like a password) and turn the timer on:

   ```sh
   echo 'ids-pi-REPLACE-WITH-A-LONG-RANDOM-ID' | sudo tee /etc/ids/ha-webhook >/dev/null
   sudo chmod 600 /etc/ids/ha-webhook
   sudo /usr/local/sbin/ids-ha-push.py     # prints "sent 200 ..." when it works
   ```

   The installer enables `ids-ha-push.timer` when `HOME_ASSISTANT_URL` is set.

The phone alerts don't go through Home Assistant: they use ntfy (see the README).
