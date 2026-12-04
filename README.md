# `keegen`
## What is it?
My overly silly password generation utility.

## How it works
By owning a **private** 128 bytes file (`Keyfile`) and inputting a string (`seed`), one gets back a reasonable password that passes most password strength checks.

## Security
> [!CAUTION]
> I have ABSOLUTELY **NO** training, formal or informal, on cryptography or cryptanalysis.
>
> **I, myself, personally** use this tool relying on a few amateurish premises:
> - The randomness of Keyfiles.
> - The resilience of the SHA-256 algorithm.
> - The 66-bits complexity of (short) passwords and the 90-bits complexity of long ones.
>
> Again, **no cryptanalysis countermeasure is guaranteed**.

> [!NOTE]
> Seeds are not needed to be secret: all security relies on the obscurity of the Keyfile!

## Extra: how to get a Keyfile?
 - On Unix: `dd if=/dev/urandom of=keyfile bs=128 count=1`
