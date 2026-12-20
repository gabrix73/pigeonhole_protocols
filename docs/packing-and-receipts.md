# Packing and receipts

On a slow link such as a LoRa mesh every box costs, so the katzenqt1 engine sends as few as it can.

## Packed boxes

A text message sent while the one before it still waits to be written goes into that box, as many
as fit in the box size the transport writes (256 bytes on a mesh, 1549 on the mixnet;
[`pack_box_sizes.txt`](../go/protocols/katzenqt1/client/testdata/scenarios/pack_box_sizes.txt) shows both). Such a box has msg_type 12:

```
[5, membership_hash, 12, [text, ...], acks, numbers, introduced_at]
```

with trailing nulls left out. msg_type 12 exists only in wire version 5, which is otherwise
version 4; version 5 is what this client writes. A reader of version 4 refuses msg_type 12 as a
type it does not know, and with it the messages and acknowledgements in the box; it tells the user
"~alice sent a message this app cannot show (type 12, version 5): update the app". A reader of
version 5 does the same for any version above 5 or type it does not know. There is no
negotiation. [`testdata/katzenqt1/groupchat_wire_vectors_v5.json`](../testdata/katzenqt1/groupchat_wire_vectors_v5.json)
holds the vectors.

## Receipts

What a member has read is acknowledged in the next message its user sends, packed or not, and in
nothing else. The engine never writes a box only to acknowledge, however long the user stays
quiet. A receipt sent on its own would be a forced interaction: a writer could post to the group
and watch for it to learn whether a reader is online, and on a mesh, where boxes cross bridges in
the open, so could anyone watching the link. Echomix rules this out: acknowledgements are never
sent automatically, so a malicious writer cannot probe whether a reader of their channel is
online. A message therefore shows as read only once a reader has said something since.

Earlier versions wrote a control message carrying the acknowledgements alone 30 seconds after
reading (`ReceiptDelay`, with the `Tick` input and `DoTick` action); all of it is gone.

`Pack` on the engine turns packing off (`pack` in Rust and Python); a client writing wire version
3 or 4 never packs.
