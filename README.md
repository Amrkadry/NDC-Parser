# NDC-Parser

Parser and editor for ATM and core banking messages. The parser is a single HTML file that runs offline: open `ndc-parser-editor.html` in a browser. Nothing you paste leaves the page.

## Supported messages

**ISO 8583**
- 1987 and 1993 field layouts; 2003 messages are read with the 1993 layout
- ASCII, BCD and EBCDIC, with hex or binary bitmaps, detected automatically
- BASE24 (`ISO` + 9 digits) and TPDU headers, 2-byte or 4-digit length prefixes
- Authorisation, financial, file action, reversal, reconciliation, administrative, fee and network messages
- Decoded values: processing code, amounts, currencies, response codes, EMV (DE55), balances (DE44/DE54), tagged private data (DE48), original data (DE90), mini-statements (DE125)

**NDC**
- Transaction request and reply, solicited and unsolicited status, terminal commands
- Customisation data, EMV configuration and journal messages are identified, with only basic field decoding

## Input

Paste one or more messages as an Echo Mirage or Wireshark hex dump, plain hex, or text. Put each ISO 8583 text message on its own line. NDC text can use `<FS>` or `\x1C` as the separator. Headings such as `Balance inquiry` or `Response:` become message labels.

ISO 8583 responses are linked to their requests by STAN and transmission time. Differences in key fields are flagged.

You can also open or drop an Echo Mirage log or a classic `.pcap` file (not pcapng).

## Live capture

`live/bridge.js` feeds traffic straight into the page. It needs Node 18 or later and nothing else. Start one of these, then open the address it prints:

```powershell
# Echo Mirage: follow its PCap or Traffic log
node live/bridge.js watch "$env:APPDATA\Echo Mirage\traffic.pcap"

# Network interface, using Wireshark's tshark
node live/bridge.js capture --port 9000 --interface Ethernet

# Relay: point the terminal at this machine, and it forwards to the host
node live/bridge.js relay --listen 0.0.0.0:9000 --target 192.0.2.10:9000
```

For Echo Mirage, set the log filename in its configuration and enable Log on the rules you want. A filename without a path is saved in `%AppData%\Echo Mirage`. PCap is the better choice because it keeps addresses and message boundaries reliable.

The connector only observes. The relay forwards every byte unchanged, and captured data stays in memory. The page is served on 127.0.0.1 only and needs the key in the printed address. TLS traffic cannot be read, and packets that arrive out of order are not reordered.

## Editing

Click any value in the Fields tab to change it. The Rebuilt packet tab gives the new packet with field and frame lengths updated, in hex, text, Echo Mirage, Wireshark, Python or C format. Use `\xNN` for binary bytes. MACs, PIN blocks and EMV cryptograms are not recalculated.

## Building ISO 8583 messages

**New ISO message** opens the builder. Start blank or from a template, then add, remove and fill in fields. You can choose the message type, encoding, header (BASE24, TPDU or custom) and length prefix. The bitmap and lengths are worked out for you, and short fixed-length values are padded.

To change which fields an existing message has, open it and choose **Add or remove fields**. This makes a copy and leaves the original as it is.

The builder checks field formats, not which fields your host requires. NDC messages cannot be built or converted.

## Sensitive data

Masking is on by default for the parsed view and JSON export. The paste box, a value opened for editing, and Copy or Download of the rebuilt packet always hold the full data. Never commit real captures; the built-in examples are made up, with a card number that fails the Luhn check.

## Limits

- Private fields differ between banks. DE48, DE125 and the BASE24 balance layouts follow one bank's format.
- NDC operation codes are set by each bank, so they are shown but not interpreted.
- ISO 20022 (XML), T24 OFS and other proprietary core formats are not supported.

## Tests

```
node --test
```
