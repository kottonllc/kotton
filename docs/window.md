# The window

Where the parts of Kotton's window live, what an app may ask of the system, and what is on the
screen before anyone is unlocked. Of the window, this tree holds the daemon's half, the sandbox
host and its runner, and the app contract; this page is what the other parts are held to as they
arrive. "Built today", at the end, says how far each line is true.

## The parts and their homes

A boundary between two of these is a boundary of authority, which is why they are separate
programs, and the protocol's decision *The product is repositories along process boundaries,
joined by the protocol* is why most are separate repositories.

| Part | What it is | Home |
|---|---|---|
| The compositor, `kuid` | owns the display and routes input; draws the frame around each app's window, the prompts an app must never draw, and everything shown before unlock | `kotton-compositor` |
| The sandbox host and its runner | run an app's WebAssembly body behind the app contract; hold no key and no store | this tree: they are the system's, so that an app can be untrusted at all |
| The app contract | everything an app may ask, as one WIT package, `kotton:app` | this tree, beside the sandbox host that answers it, until the contract's crates are cut to `kotton-protocol` |
| The app kit, package `kotton-sdk` | the Rust bindings of the app contract, and the renderer that turns a Dioxus tree into what the compositor draws | `kotton-sdk`, with a copy of the contract held to this tree's byte for byte |
| The desk (the protocol's *reference desktop*) | the dock and what stands behind the windows once a person is unlocked; an app | `kotton-compositor`, in a directory of its own that links the app kit and nothing of the compositor |
| Files | the first app: a plain file explorer over what a person keeps | `kotton-files` |

`kotton-compositor`, `kotton-sdk` and `kotton-files` start empty and take from the reference
tree only what the preview uses, without that tree's history, which stays where it is. Each
depends on this tree by a pinned commit, so a change here reaches one of them only through a
pull request there that moves the pin.

This is the protocol's decision as it reads. The desk's directory is laid
out so that moving it to a repository of its own is a move and nothing else.

Not settled here: whether, on Windows, the preview runs any app but the desk and Files.
[`windows.md`](windows.md) says how an app is confined there.

## What an app may ask

The contract is cut to what the preview's screens use. An interface comes over from the
reference tree when a step of the preview calls it, in a change that moves the contract and
the app kit together; nothing is carried for later.

- **Two worlds.** `app` is what any app is given: surfaces to draw on, the directories a
  person granted it, and a way to ask that another app be opened. `desk` is `app` and what
  only a desk needs: panels and the list of windows, a person's name as they set it and the
  identifier it stands for, the list of their devices with each one's identifier, the roots of
  what they keep, and where it is kept. The desk reads these and may change that name;
  admitting or removing a device is asked of the person on the compositor's prompt layer.
- **An app is not told who the person is.** Nothing an app is handed at launch names them;
  only the desk may ask.
- **Left in the reference tree:** calls, media, messages, contacts, records, inference,
  joining and running a host, and the world an extension fetched through.
- **No world can create an identity, unlock one, take what a person types to unlock, or read
  the words they keep for recovery.** These are not an app's to ask, the desk included.
- **The contract is defined once.** The WIT file is the authority for what each world holds,
  and this page does not restate it.

This holds the clause *never weaken capability confinement*: an app reaches only what its
world names.

What an app may read or change is shown, granted and taken back in Kotton's own screens,
never in the app's.

## What an app may cost

An app's cost is to be bounded by what it was given, on the host's side of the contract as
inside the engine. Beside the engine's limits on its memory, tables and time, there is a cap on
what the host keeps and what the runner writes for an app within one call, on what one files
call asks for, on what the daemon writes to a runner, and on what the daemon reads of a
long-lived runner's frames and standard error. The numbers and the reason for each are
constants in `core/wasm/src/limits.rs`; the daemon's are beside `MAX_RUNNER_STDIN` in
`core/app/src/daemon/apps.rs`, and what one frame of the runner's may be, which both hold, is in
`core/wire/src/runner.rs`.

| What is bounded | Cap | Past it |
|---|---|---|
| Patches one call commits | 4096, and 12 MiB | `commit` answers an error |
| Raises one call asks for | 1024, and the bytes of as many handles | `raise` answers an error |
| Launches one call asks for | 64, and 1 MiB | `launch` answers an error |
| Handles an app holds at once: surfaces, directories, roots, streams | 4096 | the call answers an error, or stops the app where the contract has none to give |
| Bytes one file read asks for | 4 MiB | `read` answers an error |
| Entries one listing asks for | 1024, and 4 MiB of names | `list-entries` answers an error, and so does `list-deleted`, which has the same cap |
| Deleted files one call puts back or lets go of | 1024 | `put-back` or `delete-now` answers an error |
| Files one ask may name to save copies of | 1024, and 256 KiB of their paths | `export-copy` answers an error |
| Files a transfer names as left out | 64 | the rest are counted and not named |
| Files an app has open outside at once, one the person is being asked about among them | 8 | `open-outside` answers an error |
| Files an app is told of as asked for outside | 64 | the first asked for of those that are over is told of no more |
| A file not yet packed that a read opens | 64 MiB | `read` answers an error until the file is packed |
| Files not yet packed beneath a folder that a listing opens | 4096, and 512 MiB in all | `list-entries` answers an error until they are packed |
| A path an app passes | 4096 bytes, beneath the folder it was granted | the call answers an error |
| One frame the runner writes to the daemon | 64 MiB for a file write, 24 MiB for the answer to a launch, a message or an input, 1 MiB for any other | a host call is refused to the app and not sent; an answer is sent as an error |
| An app's standard error, over its instance's life | 256 KiB | one line says so, and the rest is dropped |
| One frame the daemon writes to a runner | 16 MiB | an answer to a call is sent as a failure; an op is not sent, its call fails, and the instance goes on; an app whose first frame is over does not start |
| One frame a long-lived runner reads from the daemon | 16 MiB | the runner says so on its standard error and ends |
| One frame the daemon reads from a runner | the same, by its kind | the runner is killed and its instance ends |
| A long-lived runner's standard error, as the daemon logs it | 8 KiB a line, 1 MiB in all | a longer line is logged in pieces; past the total one line says so, and the rest is dropped |

Each error names the cap it met. The daemon holds the caps on a files call itself, whatever the
runner sent, because the runner is where an app's code runs. This holds the clause *never weaken
capability confinement*.

**A file is read a range at a time and a folder listed a page at a time.** `read` answers the
bytes asked for from an offset, fewer only at the end of the file. `list-entries` answers the
children after a name, in the order of the bytes of their names, and a list shorter than was
asked for is the last. The daemon ends a page where the frame that carries it would be over
4 MiB, and the sandbox host asks on until it has what the app asked for.

**A path is measured beneath the folder granted.** The sandbox host measures the name an app
passes, before the folder's own path is put in front of it. The daemon measures the whole path
the runner sent, against the cap added to the length of the longest path the app was granted, so
with several grants it measures beneath the longest. Both measure the name a list starts after
by itself, without the folder it is in. A child whose own name is over the cap is listed and
cannot be named back, as a path or as `after`.

**A write is still one call that carries the whole file.** It crosses to the daemon in base64,
so the largest an app can write is just under 48 MiB; a larger one is refused before it is
encoded.

A call that fails leaves nothing in a queue. What an app asks for in `on-surface-error` has no
answer to go in, so it goes with the next call's and counts toward that call's caps.

With every cap at its most, for one app and beside its own memory in the engine:

| Process | While | Holds at most |
|---|---|---|
| The runner | the app calls the host | 205 MiB: 13 of queues, 128 of the call's arguments (the engine's own limit on one call), 64 of the frame |
| The runner | a file write is sent | 189 MiB: 13 of queues, 48 of the file, 64 of its base64, 64 of the frame |
| The runner | it takes a file read | 29 MiB: 13 of queues, 6 of the frame, 6 of the base64, 4 of the file |
| The runner | it answers | 37 MiB: 13 of queues, 24 of the frame |
| The daemon | it reads a file write | 176 MiB: 64 of the frame, 64 of the base64, 48 of the file |
| The daemon | it answers a read of a file already packed | 16 MiB: 4 of the file, 6 of the base64, 6 of the frame |
| The daemon | it reads an answer with every queue full | 53 MiB: 24 of the frame, 29 while it is decoded |

A frame's first bytes name its kind, so the daemon reads those, takes the cap of that kind, and
reads no more than one byte past it; a frame that names no kind first is held to the least cap.
The daemon's caps are on a frame's bytes, and not on what they decode to. What the store opens
to answer a call is not counted in these sums.

**A read and a page of a folder cost the store what they ask for, once files are packed.** A
packed file is read by the pieces its range touches, and a page of a folder is found by seeking
in the store's list of packed files, which is in order and in memory. A file not yet packed is
one sealed whole, with its name inside the seal. So each range of it opens all of it, and each
page of a folder opens every such file beneath the folder to read its name. Both have a cap for
that, in the table above, and a call past it is refused before any file is opened. Files are
packed about once an hour. The cap on one file is over the most an app can write in one call, so
an app reads back what it wrote. These caps hold for every mount that is a sealed store of this
device's own. Any other store, as a paired device is, cannot say what a call would cost: `read`
and `list-entries` on such a mount answer an error, and nothing is asked of it.
Making a folder, and a delete that names one, list what is beneath it whole, and a page of what
was deleted is taken from the whole list of it, which is in memory.

## What an app deletes

**What an app deletes is kept for thirty days, and the person can put it back.** `delete-file`
takes a file out of the tree and keeps it. `delete-dir` does that to a folder and everything in
it, in one step, and each file is kept by its own path. It needs a grant to write that covers the
folder, and does not delete a folder the app's grants name, which the sandbox host refuses and the daemon does
too. `replace-file` writes a file and keeps the one
that was there; `write` over a file keeps nothing. The thirty days run on each device from when it
first held the delete. This device's own store keeps what is deleted from it. On any other mount a
file is deleted as that mount deletes, and a folder on a paired device's mount is not deleted.

**A rename is one step, and deletes nothing.** `rename` calls a file or a folder another name in the
folder it is in, a folder with everything in it. A file keeps its content id and its earlier
versions, and what it was called is not listed as deleted on any of the person's devices. What was
deleted before from the old name goes back there. A name that a file or a folder has, or one whose
delete the store has not finished, renames nothing, and nor does one that would make a path longer
than an app may pass, the thing's own or one beneath it. It needs what `delete-dir` needs, a grant
to write that covers the thing and is not on the thing itself. Nothing that is open in another
program is renamed, nor a folder that holds it: what that program saves comes back to the path it
was opened at. On a paired device's mount nothing is renamed. Where one device renames a file and
another writes it without having seen that, the renamed file and the write are both there, each at
its name. Where two devices rename one file without having seen each other's, it is at both names.

**A write and a delete made without seeing each other leave the write.** Where a file is edited on
one device and deleted on another that had not seen the edit, the edit is at its path on both once
they sync, whatever the two clocks say, and a delete made after that holds. What the edit replaced
is not listed as deleted, unless the edit was not yet packed when the delete came. Where the write
is another file made at that path, it stands there and the deleted one is listed. A folder follows
this file by file. A put back of a file deleted twice apart stands unless the other delete has the
later clock; the file is then deleted, and still kept.

**What was deleted is listed to an app that may read the person's whole tree, and put back or let
go of by one that may read and write it, and by no other.** `list-deleted` gives each file's id,
where it was, its size, when it was deleted and when this device lets it go, newest first and a page
at a time. `put-back` returns each file to its place, or under another name in the same folder, and
`delete-now` lets go of files for good. Each takes at most 1024 files and does them in one step. A
file whose place is taken, or that is no longer kept, is left by `put-back`, which answers with the
ids it left and puts the rest back; `delete-now` passes over one no longer kept. Any other grant is refused in the same words whatever was
deleted, by the sandbox host and by the daemon from its own record of the grant. A list of what a person deleted is a linked history of theirs, and what was
deleted from a folder is not in the folder, so a grant on the folder is not a grant on it. This holds
the clause *never weaken capability confinement*. An id is the name of one delete, the same on
each of the person's devices; it opens nothing, and it is given only where the path is given too.

An app built against the contract before these calls, or before those that follow, loads as it did: the host links a function by
its name, and none that was there has changed but `outside-status`, which gained a state, and
`transfer-status`, which gained two directions, what a move removed and the name a thing was kept under: an app that imports either is
built again. An app that imports one of them does not load in a
host built before it.

## What an app saves out

**An app asks that copies be saved to the computer, and the person picks where.** `export-copy`
names files under a directory the app was granted, for reading at least. The daemon has the
compositor open the computer's own dialog over the app's window, and the folder the person picks
there is the authority to write: beneath it, for that one transfer. The app is told how many files
were copied and which were left out and why, by its own names for them, and never where they went.
The person is shown the name of every file, in the order the app named them, on a card `kuid` draws
before the computer's dialog opens; the dialog's title carries only how many. `PickRaise` carries the
count and every name, each without its folder. A name is cut past 255 characters, which is the longest
a copy is written under, and an ask for the most files one may name is one frame with room to spare.
The names are from the daemon's own record of the ask, every path of which it held to the grant. In
each, a character that draws nothing or reorders the text is replaced by U+FFFD, and so is every
separator but the space, and a run of spaces is one. So nothing of a person's is written in the clear without their being told what.
The path goes from the compositor to the daemon and no further: no frame to a runner has it, no
line of the log does, and the daemon keeps no record of it. This holds the clause *never weaken
capability confinement*.

**An ask is served in answer to the person, or not at all.** It goes to the daemon with the app's
answer to an input, and only a click, a pointer release or a key is one it may go with. The
sandbox host refuses any other, and so does the daemon, which knows what input it sent. The daemon
holds each path to its own record of the grant, and an app has one transfer at a time. An ask that
is refused opens no dialog. One dialog is open at a time on the computer. Where none is shown the app is told
which it was: another one is open, the compositor is not there, or the computer has none.

**A copy is written over nothing, and is whole or is not there.** It is written as
`name.kotton-part` and takes its name by a rename once every byte is written. Where the name is
taken it is `name (2)`, or the next number that is free. A folder is left out, and so is a file that
does not read or whose name the computer cannot hold, and the rest are copied. So is one that was
written while it was copied, which is told by its size and the second it was last written: an edit
that keeps the size, in the same second as the write before it, is not seen. Only a file of 4 MiB or
more is read in more than one piece, and so could be a mix. Where the folder
takes no more, the transfer stops at that file. On Windows a character no name there may hold
becomes `_`. A copy is an ordinary file of the computer's: it is not sealed, and does not follow a
later change to the file. What a daemon killed in the middle can leave is one `name.kotton-part`,
which nothing comes back for.

## What an app brings in

**An app asks that files be brought in from the computer, and the person picks which.**
`import-into` names a folder under a directory the app was granted, for writing at least. The daemon
holds the folder to its own record of the grant and has the compositor open the computer's own
dialog, and the files the person picks there are what it reads: those files, for that one transfer.
An ask is served as one to save copies is: in answer to the same three inputs, one at a time, and
refused with no dialog otherwise. The path of what was picked goes from the compositor to the daemon
and no further. What reaches the tree is a file's bytes and its name, and the app is told of one that
was left out by its name alone. This holds the clause *never weaken capability confinement*.

**A file comes in beside what is there, and is whole or is not there.** Where a file or a folder has
the name, it stays as it was and the file that comes in is `name (2)`, or the next number that is
free. After 100 numbers that are taken, the file is left out. The store writes the file only where
nothing is, and no put, delete or commit on this device can land between the look and the write; a
conflict held at the name has it too. A write made on another device at the same name is a conflict as
any two are, and the one not shown is kept. An import into a folder that is not on this device's own
store leaves the files out. A file of
16 MiB or less is one write. One over that is streamed, and nothing is at its name until every byte
is there; it may be 8 GiB, or 256 MiB in a store that takes a file only whole. What was picked stays
where it is on the computer.

**What cannot come in is left out and said, and the rest are brought in.** A link is left out and
what it names is not read, and so is a folder and whatever else is no ordinary file. So is a file
that is too large, one that does not read or that was written while it was read, and one whose name
the tree cannot hold: a name with a `\` in it, one longer than an app could pass, or `.kept` at the
root, which is Kotton's. A file whose name is not Unicode is counted and not named. Where the store
refuses a file, the transfer stops there.

**The folder is listed all the while.** A listing opens each file beneath the folder that is not
packed yet, and refuses past a number of them. So the daemon packs before the first file and then
each time it has written half of what a listing may open: 2048 files, or 256 MiB.

## What an app copies or moves between drives

**An app asks that a thing go from one drive to another, and the daemon carries it.** `copy-to` and
`move-to` are called on the directory a file or a folder is in, with a directory of another drive and
a folder beneath it. An ask is served as one to save copies is: in answer to the same three inputs,
once in a call and one transfer at a time. It needs no grant of its own: the daemon asks its own record
whether the app reads the thing, writes the folder and, for a move, writes the thing, at the ask and
again at each file, so no dialog opens. Nothing of the content goes through the app. This holds the
clause *never weaken capability confinement*. Refused too are two directories of one drive, a whole
drive, a move of the folder that is itself what the app was granted, and a move of a file that is open
in another program or of a folder that holds one.

**What moves is removed once this device has checked the copy.** Each drive seals its content under its
own keys, so every byte is opened from the one and sealed into the other. The daemon then compares the
content id of each file in the two drives, reads the first drive's folder again, and only where every
file is there and nothing changed deletes the thing from the drive it was in, in one step, into that
drive's Trash. Otherwise it stays, and `removed` in the outcome is false. The check waits on no storage: a
device keeps what came into a drive a storage keeps until the storage holds it, whatever it was told to
keep. A file written into the folder between the last look and the delete goes to Trash with it. No
content id is told to an app or written to the log.

**A folder comes with everything in it**, its empty folders too, and where its name is taken it is
`name (2)` beside what is there; two folders are never merged. `kept-as` in the outcome is the name the
thing has there, and not where that is. A file over 8 GiB is left out, the rest
is copied and nothing is removed. Where a file does not read or is not written, or the app calls
`stop-transfer`, what had come is taken back and is not in that drive's Trash. `stop-transfer` stops no
transfer to or from the computer.

## How a transfer stands

**How a transfer stands is asked, and what is sent says only to ask.** `transfer-status` answers
from the daemon's memory: the dialog is open, so many files are being copied, or it is over and
how. The app is sent `{"kind":"kotton:transfer-changed","body":null}`, always those bytes, when the
pick is answered, or a transfer between drives starts, and when the transfer is over. While a folder
goes to another drive it is sent too when the files are counted and as the count falls, at most twice a
second. The files move in a task of their own, so other windows, and the app itself, go on meanwhile.

**A transfer ends with its window.** It ends too with a lock, with a grant of the app taken back and
with the daemon. The files already whole stay, and nothing that was moving is removed. One row in the person's own database on this device
says that the app had a transfer under way and which way it went, from when copying begins until it
is over by itself; it holds no name, no count and no place. One found at the app's next start is
answered as cut short, once, and removed.

## What an app opens outside

**An app asks that a file be opened in the computer's own program for its kind, and the person is
asked first.** `open-outside` names one file under a directory the app was granted, for writing. The
daemon has the compositor ask the person, on a card of its own over the app's window
(`OutsideRaise`, with the file's name and no place), and the compositor answers what they chose
(`OutsideAnswered`): `Open`, `Declined`, or `NotShown` where no card was shown. Only on `Open` does the
daemon write the file on the computer, and then it asks for the program (`OutsideStart`, with where the
copy is). The compositor starts it, and never a runner, and answers `Started`, or `NoProgram` where the
computer has none for the file, and nothing else of the program. It starts only a card the person chose
**Open** on, once each; the ids begin again with the daemon. For a card it will not start it answers
`NotShown`, and a start not answered in ten seconds is taken as not started: the copy is removed, and a
program that comes up after finds no file. What the program saves is brought back to
the file. The app is told how the file stands and is not told which program it was or where on the
computer the copy is. A card goes with its window, and one that went before the person answered is
answered as not shown. This holds the clause *never weaken capability confinement*.

**An ask is served in answer to the person, or not at all.** It goes to the daemon with the app's
answer to an input, as an ask to save copies does, for the same three inputs and once in a call. The
sandbox host refuses any other, and so does the daemon from what it knows itself: the input it sent,
its own record of the grant, the file's kind and how many files the app has open. An ask that is
refused shows no card and writes nothing on the computer. A grant that reads and does not write is
refused: what comes back is a write. A file that is open is not asked for again until it is closed.

**The kinds opened are a list**, `OUTSIDE_KINDS` in `core/wire/src/runner.rs`: documents, pictures,
sound and film, by the end of the name, which is what the computer picks a program by. A kind the
computer runs, or opens as a page with script, is not on it, and neither is an office kind named for
its macros or one whose name does not say whether it holds any, `doc` and `odt`
among them. What is not on the list is refused.

**How a file stands is asked, and what is sent says only to ask.** `outside-status` of a directory
answers from the daemon's memory, for each file the app asked for through that directory since it
started, by the app's name for it beneath that directory, so files of one name in two directories are
told apart. A file two directories hold is told by the one it was asked through. The answer is whether
the person is being asked, it was not opened, it is open, it is open and a save is coming in, it is
closed, or it is closed and its copy could not be removed; how many saves came back; whether the version from before is in Trash; the name
an edit was saved under where the file had changed; and why the open or the last save did not go
through. A file whose ask was refused, that the person declined, or that the computer has no program
for is one that was not opened, with the reason: closed says only that an open ended and its copy is
removed. The app is sent `{"kind":"kotton:outside-changed","body":null}`, always those bytes,
when any of that changes. An open is not a transfer: one to save copies or to bring files in goes on
beside it.

**The program is given a copy.** The daemon writes it, whole, once the person chose **Open** and before
it asks for the program, and removes it where none was started. Nothing of the file is on the computer
while the card is up, or after an answer that is not `Open`. The daemon asks all that it holds an ask to
before the card, and the file's size and place again after it. Only the person's own store on this device is
opened from, one file at a time, of 8 GiB at most. The copy has the file's name, made one that every
computer takes: a dot or a space at the end is left off, a character or a device's name that Windows
does not take is changed, and the end is one of the kinds, in small letters. The kind is judged on
that name, which is the one the computer picks the program by. The copy is in a folder made for that
open, under `outside/` in Kotton's own data folder and under no person's. The folders' names are
random and say neither who opened it nor in which app, and on Linux and macOS only the person's
account on the computer can read them. Where it is goes to the compositor and to nothing else: not to
an app, a log or the store. The compositor starts the program, and is itself started with none of
Kotton's environment variables but its own, which begin `KUID_`.

**What is saved comes back once it is whole.** The daemon looks at the copy every tenth of a second. One
that has changed and then stayed the same for two seconds is written to the file through the store's own
door, as any app's write is, so it is sealed and synced as one. On Windows, one that no program has open
to write is written sooner: once it is the same at two looks. Windows is asked by opening the copy for a
moment in a way it refuses while a program has it open to write, and nothing is read by it. A program
that opens the copy to write in that moment is refused once. Where Windows does not open it for Kotton,
for whatever reason, the two seconds hold, and Linux and macOS are not asked. So a save written in two
goes, with the copy let go of for longer than a look between them, may come back as two. A program that
saves by writing another file and renaming it over the copy is brought back the same. From the first look that sees the
copy changed until what it has is in the file, `outside-status` says that a save is coming in, for as
long as a program goes on saving, and it says nothing else of the copy. The first save
keeps the file as it was before in Trash, and the later ones of that open keep nothing more.

**A file that changed in Kotton meanwhile is not written over, and the edit is kept beside it.** A save
goes only over the content the open last knew. Where the file holds something else, the save is put in the
same folder under the next name that nothing has, `letter (2).pdf`, as a file that is brought in is.
`outside-status` answers that name and says why in words. Where the file was deleted meanwhile, the save
returns where it was, or beside what is there by then. The open goes on with the file the save made:
later saves go over it, and beside again where it was changed too. A save that could not be
read or written stays in the copy, and is said in words.

**The person says when they are done.** No computer Kotton runs on says that a program closed a file.
`close-outside` says it for them: the last save is brought back and the copy is removed. An open is
the app's and outlives its window, so its next start may close it. A last save that cannot come back
leaves the file open with the reason, and a close after that removes the copy.

**What else ends an open.** A grant of the app taken back ends all that it has open, and so does an
uninstall. The last save is the person's own, so it is brought back first, and the copy is removed
before either answers. One that cannot be brought back goes with the copy, and the log says that it was
not, by no name and no place. The program may still be running, and what it saves after an end reaches
nothing of Kotton's.

**A lock and the daemon's own quit look once more first.** While the person's keys are still there, each
copy of theirs that has changed since it was last read is looked at again half a second later. One that
is the same at both looks and reads the same twice is brought back as any save is, so a save made a second
before a lock is in Kotton after it. One that is not is being written: it is not brought back, it is
removed with the rest, and the log says so by no name and no place. All of it takes two seconds at most
for all the files that close together, and waits for no program; what has not come back by then is not
waited for, and stops when the open is ended. Then the keys close and the copies are removed. A lock a
person asks for answers once the copies are removed. Where their keys close because their time ran out the
same look is made, and the copies are removed just after.

**An open that Kotton ended is told of once.** One row in the person's own database on this device says
that an app has a file open outside. It is written before the program is asked for, and where it cannot be
the file is not opened. It is removed where no program was started, and when the open ends by the person's
word or by a grant taken back. It holds the app's id and a number of its own, and no name, no place and no
time. One that a lock, a quit or a stop of the daemon left is found when the app starts again:
`outside-cut-short`, asked of any of the app's directories, answers true the first time the app asks, and
the row is removed. Where the app does not ask, a later start is told, and where the row cannot be removed
it is told again. An open that was ended before the program had answered is told of too. The answer says no
file, and no other app is told. An uninstall removes the app's rows.

**A copy that is held is removed later.** A copy the computer will not
remove because a program holds it is said as one that could not be removed, and is tried again until it
goes. At its start, before it serves anyone, a daemon removes every copy an earlier one left, and reads
none of them.

## The card a drive is made or renamed on

**An app asks for the card and gives Kotton nothing.** `ask-new-drive` asks for the card a drive is
made on, and `ask-drive-settings` of a directory for the card of its drive. The person types the name
on the compositor's card, over the app's window, and the daemon acts on it for the person the app was
started for: it makes the drive `drive create <name> --here` makes, or renames the drive it resolved
when it took the ask. The app is not told whether a card was shown, what was typed or how it ended. It
is sent `kotton:drives-changed` after, as every app that holds the drive is. This holds the clause
*never weaken capability confinement*.

**An ask is taken in answer to a click, a pointer release, or Enter or Space**, once in a call. A new
drive may be asked for by an app that writes every drive, and a drive's settings by one that writes the
whole of that drive. The daemon holds each from what it knows itself, and any
other ask draws nothing.

**The card is raised, said again and withdrawn by its id** (`DriveCardRaise`, `DriveCardNow`,
`DriveCardWithdraw`), and answered (`DriveCardAnswered`) with a name, as often as the person gives one,
or that it closed or was not shown. The compositor is told a drive's name and never its id. A name that
is refused makes nothing, and the card says which of four kinds it was: taken, too long, not usable, or
failed. The settings card is up before the size of the files in the drive is measured, those in its
Trash included, and is told the number after; no app is told it. It is not what the drive takes on the
disk, which is padded. A name that comes once the app's window has closed or the person has locked makes
nothing.

**A card for a new drive may list who can keep it.** `keepers` of `{"New":…}` is what "Which computer
keeps it" lists, in order: `ThisComputer`, the host on this computer, which is set up if there is none,
so that the drive can be added on the person's other computers while its only full copy is on this one;
or `OnlyThisComputer`, a drive of this device's own.

```json
{"New":{"refused":null,"keepers":["ThisComputer","OnlyThisComputer"]}}
{"NamedFor":{"name":"Letters","keeper":"ThisComputer"}}
```

The second is the answer to such a card, and the card stays up as for `Named`. A card with no keeper
has no `keepers` in its bytes, `{"New":{"refused":null}}`, and is answered `Named`. A compositor that
does not read `keepers` draws that card and answers `Named`: a drive of this device's own.

**This computer is listed while no host keeps the person's first drive**, here or elsewhere: a host
keeps one drive for now, and it is that one. A drive that its host let go of is kept elsewhere. A Mac lists only `OnlyThisComputer`. A `NamedFor` whose
keeper can no longer keep it makes nothing, and the card says it failed.

**Choosing this computer makes the drive on the person's host here**, and the press is their yes to
all it takes. The name is judged first, and one that is refused stays on the card. Then the card is
taken down and the setup goes on by itself, with what "The cards about a host on this computer" says
of it shown in its place. It is the person's and not the app's: the app may close meanwhile.

- The host is set up if there is none. Where the person has not said that the network they are on is
  their home network they are asked, once; a no, or the card closed, is a no for that press, and the
  next one asks again. Away from the home network the host is down and nothing is admitted.
- The host is admitted with no code typed and no digits shown. Kotton started it, and holds its key
  since it was set up. The ceremony is on 127.0.0.1 alone and announced on no network, its code is
  handed to the host over the channel it was started with, a host that proves another key is handed
  nothing, and the six digits both ends derived are compared. A host Kotton did not start is never
  admitted this way.
- The drive is made there and kept whole on this computer, and the sync helper starts. The person's
  name for it is sealed beside `personal`, which is what the terminal and the settings of a device
  call it still.

A setup that stopped part way is finished by the next press: what is done already is not done again.

## The cards that add a drive and eject it

**A drive a host keeps is added on this device, from the window, on Kotton's card and nowhere
else.** An app that writes every drive asks `available-drives` which of its person's drives are not
added here, with no press, and is told each one's name and who keeps it, by a number of its own. Any
other app is told of none. `ask-add-drive` with that number asks for the card, in answer to a press
as `ask-new-drive` is. The app gives nothing and learns only that its drives changed.

```json
{"Add":{"name":"Letters","kept_by":"Study","keeps_unsent":false,"after_recovery":false}}
{"Add":"All"}
{"Add":"WhenNeeded"}
```

The first is the card and the others its two answers. Nothing on it is chosen beforehand: `All`
keeps all of the drive here, and `WhenNeeded` fetches each file when it is opened. Either adds it as
`kotton pin <drive> whole` or `on-demand` does, takes the card down, and has the drive among the
app's directories at once, before any of its files has arrived. `keeps_unsent` says that this device
still keeps something of the drive that its host has not shown it holds, as after an eject with the
host away. Kotton writes that down on this device as the drive is ejected, so it is said after a
restart too, until a pass has sent everything. A change made at a terminal to a drive already
ejected, with nothing unsent at the eject, is kept and sent too, and is said only until the daemon
restarts.

**After a recovery Kotton asks this itself.** The card is raised over the desk, with no app asking
and `after_recovery` true, and *Keep all of it* is the choice marked. Until the person answers
nothing is added; closed, it is asked again when their desk next starts. `kotton id recover` asks
the same as its last question, where Enter keeps all of it. With nobody at a terminal it asks
nothing, and says how to add the drive.

**`ask-drive-settings` of a drive a host keeps raises its own card**, from which it is ejected.

```json
{"Shared":{"name":"Letters","kept_by":"Study","on_now":true,"hold_off":false,"holds":"All",
           "copies":2,"can_eject":true,"unsent":false}}
"Eject"
```

`on_now` is whether this device holds a channel to that host now, or is the computer the host is on;
it is false where the channel is set off, and `hold_off` is true then. With both false the host is
not reached. `copies` is how many places hold all of it. An `Eject` takes the card down and the drive
is no longer added here: it leaves every app's directories at once, whether its host is reached or
not, and its pins on this device are removed. **Ejecting lets go of nothing.** The next pass sends
what this device has not sent, and lets go of each thing once the host has shown it holds it; with
the host away all of it stays. Where `unsent` is true the card says so when Eject is pressed:
*Some changes in <drive> haven't reached your host yet. This computer keeps them until they do.* It is true while the last pass kept something back, from a change here
until a pass that began after it has sent it, and until the first pass after an unlock, before which
it is not known. Added again, the drive is as it was. This holds the clause *a device keeps what its
person chose*.

**On the computer whose host keeps the drive there is no eject**: `can_eject` is false, and an
`Eject` sent all the same changes nothing. A name on either card, or one card's answer to the other,
does nothing, and closing either does nothing. No verb of the terminal ejects a drive.

**A drive that no host is known here to keep has its card still.** Its host let go of it and this
computer does not reach another that keeps it, or its host is gone and the other does not keep it
yet. `kept_by` is null there, `on_now`, `hold_off` and `can_eject` are false, and `copies` counts
only the computers that hold all of it. Everything this computer holds of the drive is here, and
what it had not sent is sent once a host keeps the drive: `unsent` says so meanwhile. On a computer
where the drive is not added it is the `Add` card, with `kept_by` null, that stays.

**The one way out of that is a host that lists the drive to this computer**: its host file is given
in Change host, or the computer is added again by one that has the host. There is no eject until
then, and "This computer" is not listed for a new drive here. Where no host ever lists the drive
again, both stay so.

**`"ChangeHost"` is the other answer that card takes**, on every computer, the one whose host keeps
the drive among them. The card is down, the app is told nothing, and the daemon goes on by itself
with [the cards about changing a host](#the-cards-about-changing-a-host).

A compositor that does not know the two cards answers that it could not show one, and nothing
changes.

## Closing

**Where this computer keeps a host, closing Kotton's window asks first**, since the host stops
while Kotton is closed. The daemon tells the compositor so beforehand (`ClosingAsks`), each one
that attaches and at once when a host is set up, because by the time it hears of a close the
window is gone. The compositor draws the question: *Keep open* sends the daemon nothing, and
*Close anyway* is the close it always was. With no host kept nothing is said and nothing asked. A
compositor that does not know the request answers that it does not, and closes with no question.

## Told of a change in seconds

**While its person is unlocked, a device holds a channel open to each host it connects to itself**, so
that a change made on another of their devices shows here in seconds. It begins at the unlock and ends
at the lock. Nothing of it goes through a relay: where this device reaches its host through one, it
learns of a change as it does without a channel, by the pass every 300 seconds, which goes on either
way, as does the pickup every 60.

**What the host is shown by it:** that this device is connected and its person unlocked, for as long
as the channel is held, the moment of the lock with it, and the address the device connects from. It
is shown no content by it, no name, and nothing of a change that it did not hold already. At a host
the person keeps, that is theirs. At one someone else keeps, it is that keeper's: a record of when the
person sat at this device, for how long and from where. The networks between this device and the host
are shown one connection for the length of the unlock.

`kotton device hold off` ends it on this device, for every host or, with a host's name after it, for
that one, and costs only speed. `kotton device hold on` begins it again, and it is on until set off.
`kotton status` says which hosts this device holds a channel to. The window has no switch for it yet.

## When a host is not where it was

**A device that misses a host asks the network it is on where that host is, and reaches it there with
nothing typed.** It asks as the channel above finds nothing answering at the address it holds, once
in an unlock, and once more where it has since missed the host on another network and is back. It
asks only on the network it last reached that host on, at a private address on its own link, and
never for a host it reached any other way. Each host is asked for alone. An ask is up for 30 seconds
at most.

**An ask holds a name the host alone can tell from noise, and the address the device listens at.** It
is announced on that link as an open door is, and what hears it is shown that a device there has a
door open. The name is made for one hour and one address, and no two asks share one.

**A host answers only from its home network**, where it was told its address there. It announces
nothing. It answers an ask made for it by a device it admits, once, by calling that device to say
where it listens, and sends nothing to anyone else. The device takes that from the host's own key
alone, and only an address on its own link. It changes the address it holds for the host and nothing
else, and then connects as it always does.

`kotton device hold off` ends the asks with the channel, and a locked person's device makes none.

*Not built:* asking for a host a device holds when a person says to, and finding a host that is on
another link or known by a name. A host that comes up after the ask has ended is looked for at the
next unlock.

## Finding the host while an identity is got back

**A person at home needs their words and nothing else.** After the words the window asks where they
are. Only the answer that they are at home has the network asked for their host, once. "Somewhere
else" asks for the host's line, and the network for nothing. Once a line was given before any ask,
where they are is not asked again until they begin anew. At an unlock it is the same, and words that
are not that person's are refused once the host has answered: they may be newer than this device. A
host that was not reached is said as that. Where the words open the copy this device keeps, and the
host is not reached, gives nothing for them or does not answer within a minute, the person is back
by that copy, and `Recovered` has `"alone":true`: the window says it was from this computer alone.

**The ask is made from the words and holds none of them.** It is announced as the one above is, for
30 seconds at most, and ends 5 seconds after the first host whose copy the words open. A host at
home answers it where it would answer a recovery by those words, by saying where it listens and its
key. The keys the ask was made from and is answered under stay in the daemon and go as it ends.

One host found is the host. Of more the person is asked which, and where an ask reached its bound of
16 they are asked which host even when one was found.

**A host is found once the words have opened the copy it keeps**, and is taken by nothing else. Each
host that answers from this computer's own link, 16 at most, is asked for the copy on one
connection, under a key made for that connection and never used again. The device's own key is first
shown to the host the person's passphrase is then chosen for. Nothing is written of any host before
that: not its key, its address or the name it keeps the person under.

| Prompt, as it is on the pipe | What it asks or says | Answered |
| --- | --- | --- |
| `"HostWhere"` | whether the person is at home | `"AtHome"`, `"Elsewhere"`, or `"Back"` to the words |
| `{"HostLine":{"refused":null,"looked":"NothingAnswered"}}` | the host's line, whole | `{"Line":"kotton-instance …"}`, or `"Back"` |
| `{"WhichHost":{"hosts":[{"number":1,"address":"192.168.4.31:7710","newest":true}, …]}}` | which host it is, of those found | `{"Host":1}`, or `"Back"` to where they are |

`looked` says why the line is asked for straight after the person said they are at home, and is
`null` every other time: `NothingAnswered`, no host there keeps a copy the words open, or
`CannotAsk`, this computer holds no private address on a network it can tell. `refused` is what was
wrong with the line before. `newest` marks the host whose copy of the identity's log is longer than
every other's, and none where two are as long. The prompt for the time the network is asked is
`{"Working":{"doing":"LookingForYourHost"}}`, which takes no answer. `"Back"` from the passphrase
goes to what said which host it is: where they are, which host, or the line.

A window that cannot show `HostWhere` is asked for the line, and no ask is made. No window draws
these yet.

*Not built:* the same at a terminal, and an address typed with no key.

## Before unlock

**Until a person is unlocked, no app runs.** The welcome, making an identity and unlocking are
drawn by the compositor itself, on its prompt layer, when the daemon asks. That layer is above
every window and takes every key and click while it is up, and no verb an app has reaches it.

**What a person types to unlock passes between the compositor and the daemon and through
nothing else:** not the sandbox host, not its runner, not an app. It opens a key and is not
one, and it crosses the one boundary that cannot be removed while the compositor owns the
keyboard. The compositor does not keep it past the answer. No key leaves the daemon for this,
which is the clause *never carry a key across a process boundary*.

**The words a person keeps for recovery cross the same boundary, and only to be shown or to be
typed.** They are key material, so that they may is the maintainer's answer and not this page's.

*Shown:* Kotton's own window may show the recovery words, only when the person asks to see them
right then. After making an identity the daemon asks *now or later*, and until the answer is
*now* no words exist. They are made then, shown by the compositor until the person has seen
them, and kept by neither side past that. A person who answers *later* makes them from the
terminal.

*Typed:* a person who gets their identity back types their words in Kotton's own window. They
cross to the daemon over the pipe the front door's questions use, and come back only in the
question that asks for them again: where they were refused, or where the person went back to it.
A question that is declined and put up again has none. The daemon holds them until the person
is in or has left those questions, and no longer.

No app and no other process sees them, either way. The window and the daemon are the one pair
the clause *never carry a key across a process boundary* leaves out, and for these words alone.

**A person who is let in stays in until they lock or their session ends,** so a compositor that
starts again is drawn the desk and asks nothing. When they are in no longer, the desk and the
apps started for them end, and then the window asks for their passphrase again. A session opened
anywhere else, at the terminal, does not open the desk: the window asks. One question is up at a
time, and the front door's wait as long as the person takes. The welcome is up only while the
device holds nobody: a person who comes by a join or at the terminal while it is up is asked for
in its place. While a person is being taken off the device the window asks nothing, and then it
asks for whoever is left. A question whose window went is asked of the next one. **Closing the
window quits Kotton**, before unlock as after.

The reason is reach, not concealment. An app that ran before unlock would have to be handed
the authority to make and unlock identities. The compositor is already trusted with the
display and must be, so the screens that need that trust are its own, and the second trusted
thing does not exist.

**After unlock the desk is an app,** run behind the sandbox like any other, and a person may
come to prefer another desk as they may another compositor. The `desk` world is given to the
program the daemon started as the desk, and never by a name an app chose for itself. In the
preview that is the desk Kotton ships, and nothing else can be it.

**What the system runs by default it reads from where the system is installed,** the place
and the trust of the daemon's own executable, and from nowhere else. The desk is `desk/app.wasm`
and `desk/manifest.toml` beside that executable, read at each start. An app a person installs
under the desk's id is an app like any other. Where there is no desk there, the window says so.

**An app can ship the same way.** `apps/<id>/app.wasm` and `apps/<id>/manifest.toml` beside that
executable are an app of the system's, trusted as far as the executable is and signed by nobody.
It opens for a person with no install step, and it holds what that person's grants for its id
give. Nothing is installed over an id that ships.

**Its first opening for a person gives it what its manifest asks, and asks them nothing.** An
opening is the person's when they ask for it at the desk or at the terminal. One that another app
asks for is not the first: it gives nothing, and the app opens with what it already holds. What
is recorded is an ordinary grant of theirs, signed with their key, that lasts until they take it
back: `kotton app grants <id>` lists it and `kotton grant revoke` takes it back like any other.
That happens once for each person and id. A grant taken back is not given again by a later
opening, and what a later manifest asks beyond the first is not given by opening it either: the
person gives it at the terminal, where `kotton app sideload <id>` shows what the app asks and
`--approve` signs it, as for an app from a folder. An approval made there before the first
opening stands in its place. Where the person's keys are not loaded nothing is given, and where
the grant cannot be signed or the manifest asks what no app is given, the app does not open and
the answer or the daemon's log says why. An app a person installed is given nothing by opening
it.

**A grant to files names its drive.** It covers a path in one drive of the person's, or that path in
all of them, those made later among them. A manifest asks for all with `drives = "all"` on a
`[[capabilities]]` entry; any app may, and it is approved, shown and taken back as every permission
is. Every other entry is bound to one drive when the app is approved: the terminal offers the first
of the person's drives, and `--bind <id>=<drive>:/<path>` picks another place. The approval and
`kotton app grants` say a drive by the person's name for it, and every drive as "All my drives". A
grant that an earlier build wrote names no drive: it is not used, the app it was for does not open,
and what is said is to give it again. An app does not open when its approval, or the record
of what was taken back from it or of how long what it was given lasts, cannot be read. A message to
an app that is not open is held to the same. An app that holds something already is given nothing
more by an opening that then refuses. One that ships and holds nothing yet has no such record to read
until its first opening has given it what it asks: where the records cannot be read then, it does not
open, and it keeps what it was given. A guest session that does not read is ended.

A grant can name `personal`, the tree in `data`, once a storage keeps it, and each drive this device
alone keeps. An app that asks for one drive is offered `personal` where a storage keeps it, and the
first of this device's own where none does. Until a storage keeps `personal` it is no drive: no app is
told of it, `kotton drive list` does not say it, and a grant that names it reaches nothing.

**A drive a storage keeps waits on each device until it is added there.** The device that makes
`personal` adds it. One that joins, or is recovered on, lists it for its person, keeps its index and
none of its files, and gives it to no app: a grant that names it, or every drive, reaches nothing of
it, until its person says how that device holds it: on Kotton's card (*The cards that add a drive
and eject it*, above), or with `kotton pin personal whole` or `kotton pin personal on-demand` there.
The answer is that device's own, by the drive's id, and is sent nowhere. The card takes it back.

The device makes its own first drive when a person's identity comes to it: made, joined, recovered, or
logged in with recovery words that open their keys. It asks nothing. The drive is called "My PC" on
Windows, "My Mac" on macOS and "My computer" on anything else, with " 2", then " 3" after it where a
drive the person has here is called that; nothing of the machine is read for the name. For a new
identity, `Documents` and `Photos` are made in it, empty. `kotton id create`, `id join` and `id recover`
end by saying the drive that was made, or why none was: the identity stands either way. An unlock makes
no drive.

`kotton drive create <name> --here` makes another, `drive rename` gives it another name,
and `drive list` says it is one copy, on this device. No storage and no other device is told of it.
No two drives are under one name on this device, its own and a storage's alike; another device of
the person's may keep one of its own under the same name. Names that render alike are one name:
white space in a name is read as one space, and a character that is not seen is refused. No drive's
name is empty, `*` or "All my drives", or holds `:/`. All of a drive kept here is here, so it takes
no pin.

**An app is handed one directory for each drive it reaches and path it was given there.** Every call is of
the drive of the directory it is made on, and no call names a drive: what was deleted, a transfer and an
open outside are of that drive alone, but for a copy or a move to another, which is handed a directory of each. A file the app was opened on comes first, and then the
drives, `personal` where a storage keeps it and it is added here, by the name its person typed for it if any, and each
of this device's own in the order they were made.
A directory on the whole of a drive answers `drive`: its name, who keeps it (this device, a storage on a computer of the person's, or
one a host runs), the keeper's name, and how many places hold all of it. A drive
the host on this computer keeps is kept by a computer of the person's, by this computer's name, and
what the host and this device hold of it is one place. A directory on less answers nothing. When a
drive an app reaches is made or removed on this device, or one it holds the whole of is renamed or its
facts change here, by something the person asked of this device, the app is sent
`{"kind":"kotton:drives-changed","body":null}`, always those bytes, and asks for its directories again. It is
sent when what was asked has ended: a drive made or moved, added or ejected, a storage or a device
admitted, a sync. So it is after the pass a host's word of a change begins. An app that writes every
drive is sent it too when a drive comes to wait here or no longer does. What any other sync
nobody asked for wrote or learnt is answered when the app next asks. A file an
app is opened on is of `personal`: a launch names no drive, and where no storage keeps `personal` nothing
is handed over and the log says why.

**A drive's id does not leave the daemon toward an app.** The runner is told each drive by a number of that one
instance's, which means nothing after it, and a number it was not told is refused as a path that was not
granted is. A list of apps says each drive by the name it has when the list is asked for.

**A guest's session and an imported grant are of `personal` alone.** One that names another drive, or
all of them, is refused in words, or ended where it was stored.

**Taking a grant back closes the app that held it.** An app holds what it was opened with, so
every instance of it that is open for the person ends, and its windows close, before
`kotton grant revoke` answers. The person sees the window go. The rest of what they gave the app
stands, and opened again it holds that. It is so however the grant is taken back: by a revoke, an
uninstall, an approval or an update in its place, or the end of a grant that lasts while the app is
open. An app that is still opening is closed or does not open. Nothing it asked of their files is
still being done when the revoke answers. The same app open for another person stays open.

**The desk opens an app that ships, and no other.** What it asks for is the body beside the
daemon, and an id that is not there is refused, installed or not; the daemon's log says why. An
app a person installed is opened from their terminal, or by another app whose grant lets it ask.

**An id that is both installed and shipped opens neither,** whoever asks. Nothing is chosen for
the person: the terminal and the daemon's log say that `kotton app rm <id>` uninstalls the
installed one. That takes its data and everything it was given under the id (its grants, those
over schemas among them, the schemas it handles and its roles), and the one that ships opens with
none of it. One record stays under the id through an uninstall: that the app that ships was given
grants, where it was. Its first opening is then behind it, whatever was installed there since.

## The cards about a host on this computer

**Three prompts are about a host on this computer.** The daemon raises them once this computer was
chosen to keep a new drive.

| Prompt, as it is on the pipe | What it asks or says | Answered |
| --- | --- | --- |
| `"HomeNetwork"` | whether the network this computer is on is the person's home network | `"Yes"` or `"No"` |
| `{"HostReady":{"line":"kotton-instance …"}}` | the host keeps the drive asked for; `line` is the host's line, which confers nothing | `"Seen"` |
| `{"HostStopped":{"why":"NotHome"}}` | no drive was made | `"Seen"`, or `"Again"` |

`why` is `NotStarted`, `NotHome`, `CannotTellNetwork`, `NotYourHost`, `DigitsDiffer`, `NotReached` or
`Failed`; `"Again"` is taken for each but `NotHome` and `NotYourHost`. The prompt for the time a
host is being set up is `{"Working":{"doing":"SettingUpYourHost"}}`, which takes no answer. A press
that ends once the person has locked says nothing and asks nothing.

## The cards about changing a host

**Six prompts give a drive another host.** The daemon raises them once the person chose Change host
on the drive's own card, on a task of its own: closing the app's window ends nothing. No app raises
one or is told of it.

| Prompt, as it is on the pipe | What it asks or says | Answered |
| --- | --- | --- |
| `{"ChangeHost":{"kept_by":"Study","refused":null}}` | what the other host gave; `refused` is `NotRead` or `OnlySaysWhere`, of what was given before | `{"HostGiven":"…"}` or `"Back"` |
| `{"HostAt":{"host":"Harbor","address":"203.0.113.9:7710"}}` | whether to connect there, which is where the line given says the host is, and, where that host does not keep the drive, to move the drive to it: no later card asks | `"Yes"` or `"No"` |
| `{"HostDigits":{"digits":"798095"}}` | whether the host shows the same six digits; a yes takes the host and moves the drive to it | `"Yes"` or `"No"` |
| `{"HostGone":{"host":"Study","holds":"WhenNeeded","words":"StillWork"}}` | whether to let go of that host, which the person said is gone, and have the other keep the drive; `holds` is `All`, or `WhenNeeded` where only the files opened here are on this computer, and then the rest is lost; `words` is whether the recovery words made earlier get the person back in after it | `"Yes"` or `"No"` |
| `{"HostChanged":{"kept_by":"Harbor","line":"kotton-instance …","moved":true}}` | that host keeps the drive | `"Seen"` |
| `{"HostChangeStopped":{"why":"OldHostSilent","host":"Study"}}` | the host was not changed, or not wholly | `"Seen"`, `"Again"`, or `"Gone"` |

**What is given decides what is dialled.** The line of a host this computer has is shown as an
address and dialled after the yes. That yes also moves the drive where the host does not keep it
already; where it does, nothing is moved and `moved` is false. The invite of a host is taken by the
ceremony an invite has, on the computer that holds the identity's key and on no other: any other is
told `RunItElsewhere`. A computer whose own log names a newer key than the one it holds is one of
those others. For anything else the card comes back with `refused`, and nothing is dialled. What was
given may be an invite, which lets its holder in, so it is in no line of the log.

**The host the drive is on lets go last.** The other host is handed what gets the person back in and
serves it back before anything is copied; the words made before the change recover from it. The host
that is left keeps its copy of that, and nothing of the drive.

**`line` is what a host file holds.** It says where the host is and lets nobody in. Another of the
person's computers follows by it only where it has the host already, which is one that synchronized
while the change was going on; any other is told `NotHeld`, and is added again. It is null where
this computer holds no address for the host. A computer that asked the old host after it let go has
the drive from no host: its card has `kept_by` null, and so has the `ChangeHost` that is asked from
it, and the file is given there. Nothing is moved, and what that computer had not sent goes to the new
host at its next pass. The line of a host that answers and does not keep the drive ends in
`NotChanged` with no `host`, and `"Again"` asks for another.

`why` is `RunItElsewhere`, `NotHeld`, `NotThatHost`, `NoAnswer`, `NotAdmitted`, `DigitsDiffer`,
`NotTaken`, `OldHostSilent`, `CopyNotKept`, `NotChanged`, `BothHold`, `NotThereYet` or `Failed`;
`"Again"` is taken for `NoAnswer` and for each from `OldHostSilent` on, and `"Gone"` for
`OldHostSilent` alone. At `BothHold` the new host keeps the drive and `host` still holds its copy. At
`NotThereYet` the host that was gone is let go of and `host` does not keep the drive yet, or not all
that this computer holds of it, which is here still. At any other the try moved nothing: the drive is
where it was, and where a host that was gone was let go of before, no host keeps it yet.
Where what is on the record of a change does not read, it is `Failed` and the record stands. A
change that was cut off is finished by the next press of Change host, before anything is asked.
While the daemon works the window is told `{"Working":{"doing":"ReachingYourHost"}}` or
`MovingYourDrive`. Nothing is asked or said once the person has locked. Making this computer's own host the new one is not built.

**Only the person says that a host is gone, and only of one that did not answer.** `HostGone` is
asked where no other host keeps the drive, on the computer that holds the identity's newest key, and
nothing of it is chosen for them. `holds` is read from what is on this computer and not from what it
is set to keep, and is `WhenNeeded` where this computer never synchronized with that host. It says
nothing of what another computer sent to the host since this one last synchronized: that is on that
computer. After a yes the new host is handed what gets the person back in, and serves it back, before
the one that is gone is let go of on this computer and in the person's set. Then the drive is made at
the new host, and one pass carries to it what this computer holds before `HostChanged` is said.
Should the host that was gone answer again, nothing it keeps is merged, and it is not told to drop
anything.

**What gets the person back in is this computer's alone then**, there being no host to read it from:
its log, and a sealed copy for each set of recovery words that it holds one for. `words` says what
that comes to, before the yes. `StillWork`: every set made earlier gets the person back in from the
new host. `SomeLost`: this computer holds no copy for some sets, and those do not. `AllLost`: it
holds none, and no words made earlier do. `NoneMade`: there were none. The sets are those in this
computer's log.

**Another of the person's computers is not told that the host is gone** until it reaches the new one.
It follows by the host's line where it has the new host, and otherwise once it is added again. It is
then told `OldHostSilent`, and the person says there too that the host is gone. The drive is on the
new host by then, so `HostGone` is not asked. Where the old host answers again, that computer goes on
with it, and its person removes that host there with `kotton device revoke`.

## Built today

- The daemon's half of the compositor's channel and of the prompt layer, and their wire
  types, are in this tree. The daemon asks the welcome, the offer of recovery words, the
  unlock and the questions that get an identity back on that layer, and starts the desk after
  them; tests that play the compositor hold each,
  and that no line of the daemon's log carries a passphrase or the words. The screens that draw
  them are `kotton-compositor`'s to land.
- One frame on that channel is at most 20 MiB each way, `MAX_KUID_FRAME_LEN` in
  `core/wire/src/kuid_ipc.rs`, which holds the most one call commits. A frame over it is refused
  and not cut, at the end that sends and at the end that reads.
- A lock ends the desk and every app started for that person, as the end of their keys' window
  and of their last session do, and an attached window is asked to unlock. What the desk or an
  app starts is started for the person it was itself started for, so it ends with them. The desk
  is answered only about the person it was started for, and only while they are in. A test holds
  each.
- The close of every surface of the desk and those apps is written to the compositor before the
  question is, and before a new desk's surface opens, and no frame about a surface follows its
  close. Neither the closes nor the question wait for an app. A call an app is answering is
  dropped, and its process killed, without its moment to finish; the others are asked to finish
  after, each beside the others, and are killed after two seconds. An app still starting when its
  person locks is ended the same way: what it had open is closed before the question, and nothing
  of it is opened after. Nothing the desk or an app asked to start is started once it has ended.
  A test holds each.
- A file a person opened with an app is that app's until the instance ends, by a lock as by its
  window closing: the app's next start ends the grant before it reads what it holds. A test holds
  it.
- A window that was let in on a session opened there asks again once that session ends, once the
  person is locked, and never opens the desk for a session opened at the terminal. A question the
  compositor cannot raise, or a list of people that cannot be read, is tried again every two
  seconds while that compositor is attached.
- On a device that holds several people the window asks for one: one this daemon has loaded, and
  otherwise the first that was made. The device keeps no time a person was last here, and
  choosing between them is not built.
- The compositor leaving with status 0, or saying that the window was closed, stops the daemon.
  Leaving with status 4, it says that this machine cannot show a window: it is not started again,
  one line of the daemon's log says so, and Kotton runs on without the window. Any other exit is a
  failure: the compositor is started again and the front door raised on it. The rule is written in
  `core/wire/src/kuid_ipc.rs`, and the compositor is held to it there.
- The daemon starts the window as it starts, where `kuid` and the desk (`desk/app.wasm` and
  `desk/manifest.toml`) are beside its own executable and there is a display: on Linux `DISPLAY` or
  `WAYLAND_DISPLAY`, and on Windows and macOS always. Where something is missing it runs without the
  window, and one line of its log names what. The terminal works beside the window as without it.
  `display-server.enabled` recorded `false` starts none; recorded `true` it says what is missing as
  an error, in `kotton sidecars` too, until a window is started. A daemon that `kdeviced` started
  for one person on a device starts a window only where the switch is recorded and is not `false`.
  No command records it yet. Tests hold each. Nothing here builds the window or the desk, so a
  daemon built here runs without one.
- The sandbox host, its runner `kotton-runner` and the app contract are in this tree, in
  `core/wasm`; the contract is `core/wasm/wit/kotton-app.wit`. Besides `surface`, which every
  app has, the host links an interface into an app only when a grant or the daemon's word that
  it is the desk gives it, so one it was not given is absent. Being the desk gives `apps`, to ask
  that an app be opened, beside the desk's own interfaces; it does not give `files`, and what the
  desk's manifest asks decides nothing. The crate's tests hold that with small components written
  for them.
- An app that ships opens for the desk's person. The integration suite puts a desk and an app
  beside a daemon, and holds that a key pressed at that desk opens the app, and that the app lists and
  reads a file of that person's through the real runner, given what its manifest asks by that
  opening and nothing by an opening after the grant is revoked; and that with the person locked no
  such app is started. The daemon's own tests hold that a second opening records nothing more, that
  an installed app is given nothing by opening it, that the desk is refused an installed app that does
  not ship, that an id both installed and shipped opens neither, and that a launch of an id with
  a separator or `..` is refused. No app ships from this tree.
- An app closes when a grant of it is taken back. The integration suite holds, through the real
  runner, that an app at the desk that is reading is closed when `kotton grant revoke` answers and
  is shown no file kept after, and that an uninstall closes the app too. The daemon's own tests hold
  it for each way a grant is taken back, for an app that is still opening, and for a call of the
  app's for a file that is under way.
- An app copies and moves a thing between two drives through the real runner: the integration suite holds
  that a move cut short by the daemon's end leaves the thing whole where it was, that a stopped one leaves
  nothing where it was going, that a move into the drive a storage keeps ends with the storage away, and that
  the two drives share no pack after. A test of the store cuts the power at each step. None of this has been
  run on Windows or macOS.
- What `keep` records about each device's folders, under `/.kept` in the person's tree, is Kotton's
  and is not shown to an app: whatever folder an app was granted, nothing is there for it to list,
  read or change. A test holds it.
- An app deletes a folder of a person's, lists what was deleted, puts a file back at its place and
  beside another, and lets go of one for good, through a real daemon and the real runner; and an
  app granted a folder is refused all three calls in the same words before and after a file of
  that folder is deleted. The integration suite holds both. No app from outside this tree calls
  them yet: the app kits do not carry them.
- An app renames a file and a folder in the folder it was granted, through a real daemon and the real
  runner, and is refused a taken name, a name that climbs and the folder it was granted. The
  integration suite holds it. No app from outside this tree calls `rename` yet.
- An app saves copies of a person's files out to a folder they pick, through a real daemon and the
  real runner, with a test playing the compositor. The integration suite holds that the copies are
  the files byte for byte, that a taken name stays as it was with the copy beside it, that the window is sent the count and the
  names, that an ask at a message or at any other input raises no dialog, that nothing is
  written elsewhere or on an answer nobody waits for, and that where they went is in nothing the app
  draws and no file of the daemon's. The daemon's own tests hold each refusal, each reason a file is
  left out, and that no line of the log says where. The rename on Windows and macOS has not been run.
- An app brings files a person picks into a folder of theirs, by the same daemon, runner and test. The
  integration suite holds that they arrive byte for byte, one of 17 MiB among them; that a taken name
  stays as it was; that a link is not followed; that a folder of thousands is listed while 500 more
  come in; that closing the window leaves whole files; and that where they were is in nothing the app
  draws and no file of the daemon's. The daemon's own tests hold the rest: each refusal, each reason a
  file is left out, and that no line of the log says where. On Windows a picked link is refused by
  other calls, which have not been run.
- A file is opened outside, and its saves come back, through a real daemon and the real runner, with a
  test playing the compositor and the program. The integration suite holds that the copy is the file
  byte for byte when the program is asked for, and that no copy is there while the card is up or after it
  was declined or not shown; that saves in place and by a rename come back; that the
  version from before is in Trash once after three saves; that where the file changed meanwhile, each save
  is kept beside it and it stays as it was; that a close removes the copy, and that a grant taken back, an
  uninstall and a lock each have removed it when they answer, with the last save brought back by each; that a
  save made one second before a lock, before the keys' time runs out and before a quit is in Kotton after;
  that an open one of those three ended is told of at the app's next start and not at the one after, the
  quit by another daemon on the same directory;
  that an ask at a message or a launch is refused with no card; and that where the copy was is in
  nothing the app is told and no file of the daemon's. The daemon's own tests hold each refusal and the two
  caps, that an edit of a file deleted meanwhile returns where it was, that a file past the
  size bound neither goes out nor comes back, that Import and Export go on beside an open, that nothing is
  written through a link in place of the folder of copies, that a copy that is held is tried again, that a start
  removes what was left without reading it, and that no line of the log says where. On Windows the folder has the
  access its parent gives it and no narrower one. None of this has been run on Windows or macOS, with the
  real compositor or with a real program. The compositor in `kotton-compositor` has to follow
  `OutsideRaise` without a place, `Open` and `OutsideStart` before the two open a file together.
- A drive is made and renamed on a card an app asks for, through a real daemon and the real runner, with
  a test playing the compositor. The two cards are not drawn yet: `kotton-compositor` has to follow
  `DriveCardRaise`, `DriveCardNow` and `DriveCardWithdraw`.
- A drive a host keeps is added and ejected on its cards, through two real daemons, the host's real
  program and the real runner, with a test playing the compositor. The two cards are not drawn yet:
  `kotton-compositor` has to follow `Shared` and `Add`, and draw the line that says something is
  unsent.
- A drive is made on the host on this computer from the New drive card, through a real daemon, the
  real runner and the host's real program, with a test playing the compositor: a network said to be
  home and one said not to be, a host under another key, a setup that stopped part way, and a sync
  helper that runs after. That digits that differ end the ceremony is held with its two ends in one
  process. None of it has been run on Windows or with the real compositor.
- A window that attaches where a host is kept is told that closing asks, one where none is kept is
  told nothing, and one that cannot read the request still closes Kotton, with a test playing the
  compositor. The question is not drawn yet: `kotton-compositor` has to follow `ClosingAsks`.
- Not built for a file open outside: choosing which program opens it;
  taking away the card of an ask that ended while it was up, whose answer then moves nothing; and opening a
  file from a mounted drive. An open standing on a grant that ends by time or by count is not ended by that
  end; nothing makes such a grant.
- Not built: bringing in or saving a folder; replacing a file by one that comes in; a count while
  copying; and a way to stop but closing the window.
- An app that is open for a person is raised when it is asked for again, and restored if it was
  minimised; the one that runs goes on, and nothing is started. A file named for an app that is
  already open is not handed to it: its window is raised and the call says that the file was not
  opened. A window open for somebody else is not raised. A test holds each.
- A component built from Rust runs through a real daemon and the real runner, with no window,
  and reads what a person keeps. The integration suite keeps two folders with `kotton keep` and
  installs an app granted one of them. It holds that the bytes the app reads are the bytes
  kept; that the names it tries for a file in the other folder, climbing or absolute, resolve
  inside its own and are not found; and that on Linux its runner is confined by the kernel. The
  app is written against the contract; none built with an app kit has run here.
- On Windows the daemon starts the runner inside the operating system's sandbox or not at all.
  The Windows job holds that the same app, launched by the daemon's own code in the real runner,
  reads a file it was granted and is refused one it was not, with the files answered by the test
  and not by a store. A launch on a person's own PC, as an ordinary user, has not been run;
  [`windows.md`](windows.md) lists what that run is to hold.
- The caps on what an app may cost (above) are each held by a test at its boundary, except that
  the ending of a runner over its frame cap, and what the daemon does in place of a frame over
  its own, have tests on Unix only. That an app whose first frame is over the cap does not start
  has no launch test.
- A window has a desk or a question. A desk that ends while its person is in, by itself or because
  its surfaces were closed, is started again for them. One that ends within ten seconds of its
  start is started once more; where the next ends as soon, the window says there is no desk, and one
  is tried again when that has been answered. Before any question for somebody to come in, what was
  started for the person before is ended by the step a lock uses, though a session of theirs opened
  elsewhere lives on, so no question is up over a desk. An app whose window is closed while it is
  starting is ended too. A test holds each.
- Owed: a set of recovery words whose window went before the person said they had them stays
  valid, though nobody may have read it. Retiring a set is decided with the You screen, where
  words are made again.
- No archive packs the runner, so an installed Kotton has none.
- The daemon's verb that starts an app, which `kotton app launch` calls, tells an app that is
  not the desk neither the person's name nor their identifier. The runner's process is given
  neither `KOTTON_USER` nor `KOTTON_USER_DID`, on every system, and what it is sent says that
  it was started for a person and not which. A test at each holds it.
  [`windows.md`](windows.md) says what the rest of that environment is.
- The daemon answers a desk call only for the instance it started as the desk, and refuses it in
  words while that desk's person is not in. The same call
  from any other instance ends that instance, and a test holds it.
- The daemon alone verifies an app's grants. The runner is sent what comes of them: which
  interfaces the app has and until when, and, when it asks, each path it reaches and the number of the
  drive it is in. No grant, no key and no drive's id is in what it is sent. Nor, for an app that is not
  the desk, is the person's identifier or the name they are kept under here: where the app's program is,
  which it is sent, is in Kotton's own folder and in none of the person's. A test that searches those
  bytes holds it. The desk's runner is sent the roots of what its person keeps, each with its members'
  identifiers and where on this computer its files are.
- The integration suite holds, through the real runner, that a file an app writes in a drive of one
  device's own is in no directory of the same app on another device, and that the storage keeps nothing of it.
- The runner's wire carries the calls the two worlds have and no other: it has no frame that
  makes an identity, unlocks one or suggests a passphrase. A frame naming anything else is
  refused where it is read.
- The daemon runs the `kotton-runner` beside its own executable, and nothing in its environment
  names another.
- The compositor is in `kotton-compositor` and the app kit in `kotton-sdk`. The desk and Files
  are in no repository but the reference tree.
