# Pictures of cameras

**Context.** Many cameras show their video over RTSP to anyone on the network who asks. A picture of it makes that plain. It can
also show a room with people in it.

**Decision.**

- **Off at first,** with one switch for the installation and one for each device, which counts more. What a picture can show is
  said right next to both. For web pages it's the other way round: they're on with the profile, because a page is made to be
  looked at.
- **Nobody ever logs in.** A camera that wants a login isn't asked again until a person says so, because each further try would
  look like an attack in its log. Its earlier pictures are deleted.
- **Only the address that the camera gives, or `/`.** Makers have well-known paths, and trying them is guessing. The page says
  that there's no picture for this reason. A camera gives its address in the TXT record of an `_rtsp._tcp` service over mDNS.
  One that seems to have a login in it isn't used, because asking there would be logging in.
- **One picture, once a day.** The worker asks for the stream over the connection that it has, takes the first complete picture,
  and says goodbye. A camera that allows few viewers has one more for a few seconds.
- **No text is read from it.** A picture of a room has none that's of use, and it isn't in the search.
- **Panoptes ships no decoder for H.264 and H.265.** Pictures in JPEG need none. For the others, the repository has a recipe,
  `deploy/images/decoder`, and whoever wants it builds the container. No published image, release or train has it. Without it,
  the page says what the camera sends, and that it takes a decoder.
- **The decoder is as cut off as text recognition:** no network, no files that it could write, one picture at a time, and
  everything that a picture leaves behind is ended before the next. It's an ffmpeg with these two decoders and nothing else.
  The formats are complicated, and a stranger's camera chooses the bytes.

**What's known about the decoder, and what isn't.** This is no legal opinion.

- Known: built like this, ffmpeg says itself that it's under the LGPL 2.1 or later. The build fails if it says anything else. The
  license text is in the image.
- Known: H.264 and H.265 are covered by patents, which is a matter apart from the license of the code. There are pools that
  license them.
- Not known: which of these patents are still in force and where, and whether somebody who builds this for their own network
  needs a license. Nobody has checked that for this project.

**What this doesn't settle.** Anybody on a camera's network can announce an address for it over mDNS, so they can have the worker ask
the camera's own port for another path. That only happens where pictures are allowed, and only ever reads. An announced path with a
login in a plain form like `/name/1234/` can't be recognized for certain, and addresses that the camera itself names in its RTSP
answer aren't checked for login words (they only go back to that camera over the same connection). An image that's built once stays
as it is, with the bugs that ffmpeg had then. The guide says to build it again after each upgrade and once a month, and nothing checks that.

**Rules out.** Trying passwords, guessing paths, and a published image with the decoder.
