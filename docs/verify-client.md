# Verify the client you run

The code in your browser handles your private keys. A relay that serves this code could change it for everyone or for one person. This guide lists what PairRight does about that, from the least effort to the strongest protection.

## What happens automatically

The page pins every script by SHA-384, including modules that other modules load, and the content security policy allows nothing else. The service worker stores a copy after checking each file by SHA-256 and uses it on later visits. A new version waits for your approval. The **Security** page compares the files that the relay serves now with its client manifest.

These steps catch partial changes, such as a modified cache or a single replaced file. They do not stop a relay that replaces the page, the service worker and the manifest together, because those come from the same place.

## Compare a relay with a release

This check uses information from outside the relay. Download `pairright-client-v0.2.0.tar` from the release and [verify its signature](releases.md#verify-a-signed-release). Extract it and run the following command inside with Python 3.12 or later. It needs no other packages.

~~~sh
python3 verify_client.py https://share.example.org
~~~

It downloads every file, compares the digests and checks the script policy. A nonzero exit status means the page is different. You can also compare the client digest on the Security page with the one in the release notes. A relay could still answer this tool honestly and serve something else to you.

## Run your own copy

The strongest option takes the relay out of the picture. The same bundle can serve its checked files on your own computer and pass only API calls to the relay.

~~~sh
python3 local_client.py --relay https://share.example.org
~~~

Open the address it prints, choose **Restore a key backup** and select your saved `.pairright` file. The relay now receives public data and encrypted packages and never supplies code that touches your keys. The tool refuses to start if any file differs from the manifest, listens only on your computer and accepts requests only from its own page. Your browser saves keys for this address separately, so use the same port each time.

## Reproduce the bundle

There is no compiler or minifier. The served files are the files in this repository, and the build only fills in digests. From a checkout of the release tag, these commands produce the same archive byte for byte.

~~~sh
python3 scripts/build_client.py --check --archive dist
sha256sum dist/pairright-client-v0.2.0.tar
~~~

Compare the result with `release-manifest.json`. Fonts and the QR library match the versions in package-lock.json, which `npm ci --ignore-scripts` followed by `sh scripts/vendor.sh --check` confirms.

You still trust your browser, its extensions, your device and the source code itself. None of these steps replaces a review of the code.
