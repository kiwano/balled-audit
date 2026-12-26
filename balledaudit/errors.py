## Exceptions shared by the modules.


class Stop(Exception):
    ## Stops the whole run.  The message is shown to the user; any
    ## untrusted text in it has already been through display.safe().
    pass


class Reject(Exception):
    ## Rejects one package (status FAILED).  Same rule for the message.
    pass
