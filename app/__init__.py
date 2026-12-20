"""The Qanat server: it introduces devices to each other and keeps sealed mail for those that sleep.

It knows who has an account, which devices exist and how many bytes lie where. It never learns a
name of a file, a word of its content or a key, and it has no code that could: that is all in
`qanat/`, which runs on the devices.
"""
