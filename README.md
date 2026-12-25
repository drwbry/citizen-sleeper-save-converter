# Citizen Sleeper save converter

Moves a Citizen Sleeper save from PC Game Pass (the Xbox app) to Steam.

**[Open the converter](https://drwbry.github.io/citizen-sleeper-save-converter/)**. It runs in your browser and doesn't upload anything.

I played this on Game Pass, bought it on Steam later, and wanted my old Sleeper back. Copying the files doesn't work because the Steam version encrypts its saves and the Game Pass version doesn't.

## Does it work?

It worked for me: one save, one slot, on Windows. The game loaded it, saved over it and loaded it again. Saves with two or three slots should convert, but I haven't tried one in the game. If you do, please open an issue and say how it went.

It only handles the first game, and only in this direction.

## Wanted: a Citizen Sleeper 2 save

I'd like to add Citizen Sleeper 2, but I only have it on Steam. I need a save from the PC Game Pass version to see how it's stored. If you have one, [share it here](https://github.com/drwbry/citizen-sleeper-save-converter/issues/new?template=citizen-sleeper-2-save.yml). The form shows which folder to zip so you don't post your Xbox ID. I can't promise it will work out, but without a save I can't start.

## How to use it

1. On the PC you played on, press Win+R and open `%LOCALAPPDATA%\Packages\SurpriseAttackPtyLtd.CitizenSleeper_8k24hnfn3vvj0\SystemAppData`. Copy the `wgs` folder to your desktop. Don't uninstall the Game Pass version yet, because that deletes the original.
2. Choose that folder in the [converter](https://drwbry.github.io/citizen-sleeper-save-converter/) and download the zip.
3. Start a new game on Steam, play until it saves, then close the game.
4. Open `%USERPROFILE%\AppData\LocalLow\Jump Over the Age\Citizen Sleeper` and make a copy of the whole folder.
5. Unzip the download into it and replace the files. This overwrites any Steam save in the same slot.
6. Start the game. If Steam reports a cloud conflict, choose the local files.

If the save won't load, close the game, put your backup back, and open an issue with the error lines from `Player.log` (it's in the same folder). Please don't attach your `wgs` folder. Its name includes your Xbox ID.

### With Python instead

Python 3.8 or newer, nothing to install:

```
python convert.py path\to\wgs converted
```

## What it changes

Your progress data is passed through untouched. The converter:

- finds the save files inside the Xbox container folder
- renames one .NET type (`InternalStringComparer` to `GenericEqualityComparer<string>`) to match what the Steam version writes
- encrypts the result the way the Steam version does: DES-CBC, with a key made by PBKDF2-SHA1 from the game's fixed password and a random 8-byte IV, which is also the salt
- writes a plain text `saveinfo.dat` with the slot labels

## Tests

```
pip install cryptography
python -m unittest discover tests
```

They need Node too, and use made-up saves.

## Credits

Unofficial, and not connected to Jump Over the Age or Fellow Traveller. No game files are included. Thanks to the people who posted sample saves on [XGP-save-extractor #98](https://github.com/Z1ni/XGP-save-extractor/issues/98). Written with help from Claude.

If it saved you a replay, you can [buy me a coffee](https://ko-fi.com/lyrex). The tool is free either way.

MIT license.
