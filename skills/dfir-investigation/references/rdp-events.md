# Did a Remote Desktop session open or resume?

Check the provider and channel before using an event number. Choose
the relevant direction. Keep the records on either side of the change.

## Host accepting a connection

1. In TerminalServices-RemoteConnectionManager, distinguish a listener
   or authentication event from evidence of desktop use.
2. In TerminalServices-LocalSessionManager/Operational, follow the
   same session ID through logon (21), disconnect (24), reconnect
   (25) and logoff (23) where present. Start with the preceding state.
   Record the user and address on each transition. A disconnect can
   leave the session available to resume.
3. Check Security 4778 and 4779 for reconnects and disconnects.
   Local switching can also generate these events. Test the session
   name, client and address before calling it remote. Leave missing
   addresses unknown.

## Host initiating a connection

In TerminalServices-RDPClient/Operational, follow each attempt from
the target name through the last recorded result. Distinguish errors,
connections and disconnects. Confirm interactive use on the destination
if available. Client connection records alone cannot establish it.

Return the requested sequence with account, endpoints, times, decisive
export lines and any unresolved transition. An event near a connection
in time needs its own link to that peer.
