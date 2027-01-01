# `keegen`
## What is it?
My humble password generation utility.

## How it works
By owning a **private** 128-byte file (`keyfile`) and inputting a string (`seed`), one gets back a reasonable password that passes most strength checks.

## Security
> [!CAUTION]
> I have ABSOLUTELY **NO** training, formal or informal, on cryptography or cryptanalysis.
>
> **I, myself, personally** use this tool relying on a few amateurish premises:
> - The randomness of keyfiles.
> - The resilience of Argon2id.
> - The c. 66-bit complexity of standard passwords (or 90-bit of long ones).
>
> Again, **no cryptanalysis countermeasure is guaranteed**.

> [!NOTE]
> Seeds are not needed to be private: all security relies on the secrecy of the keyfile.

## Extra: how to get a Keyfile?
 - On Unix: `dd if=/dev/urandom of=keyfile bs=128 count=1`
