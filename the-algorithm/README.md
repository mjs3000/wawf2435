# the algorithm — misc

Author / Team: niggæ  
Category: misc  
Difficulty: [not shown]  
Points: 200  

---

## 1. Challenge Overview

> Every move has a meaning. The message is already waiting.
>
> The key is something every cuber knows.

the last line of the description was the one that landed. "the key is something every cuber knows" pointed straight at cube notation and last-layer cases, and that matched the ten diagrams on the sheet. the poster's tagline, "Look closer than the eye can see," said much the same thing. the challenge came with a [poster](TheAlgorithm_poster_clean.png) and a [sheet of ten cube diagrams](knor_cubes.png). all i had to do was turn the diagrams into the flag.

![the algorithm challenge poster](TheAlgorithm_poster_clean.png)

## 2. Initial Analysis

ten cubes sat on the sheet, two rows of five. each was a 3x3 top face with four thin side strips, the usual way to draw a last layer. the odd cubes had all-yellow tops and colored strips. the even ones had yellow and gray stickers on top. that split them into PLL (permutation of the last layer) and OLL (orientation of the last layer), and the search space was 57 OLL cases plus 21 PLL cases.

![the ten cube patterns](knor_cubes.png)

cube 2 made a good first test. only its center sticker was yellow, so the top face read `000010000` row by row. reading the four side strips clockwise from the top gave `010111010111`, with yellow as 1 and gray as 0. that is the dot case, OLL 1. once the bit string came out right, the rest of the sheet was mechanical.

## 3. Methodology

i treated the whole thing as pattern matching. for OLL i only needed to know which stickers were yellow, so yellow became 1 and gray became 0. for PLL the top face was all yellow and the side strips carried the information, so i compared the color arrangement instead. the strips are read clockwise from the top: top, right, bottom, left.

the reference patterns came out of the algebra of the turns. if an algorithm `A` takes a case `C` to the solved cube `S`, then applying the inverse sequence `A^-1` to `S` gives `C`. concretely, parse `A` into face turns, reverse the order, and invert each turn: `R` becomes `R'`, `U2` stays `U2`, and so on. [cfop-tracker](https://github.com/linluiben/cfop-tracker) has the OLL and PLL algorithm list and a small cube model that applies this inverse. the core of the check was:

```js
const Cube = require('./js/cube.js');
const Algs = require('./js/algs.js');

function view(state) {
  const f = Cube.facelets(state);
  return {
    face: f.U.join(''),
    top: [f.B[2], f.B[1], f.B[0]].join(''),
    right: [f.R[2], f.R[1], f.R[0]].join(''),
    bottom: [f.F[0], f.F[1], f.F[2]].join(''),
    left: [f.L[0], f.L[1], f.L[2]].join('')
  };
}

for (const item of Algs.all()) {
  console.log(item.id, view(Cube.caseState(item.alg)));
}
```

strip order needed some care. the top strip is the back face row next to `U`, but the back face is read from outside, so its left-to-right order is reversed. the right strip is reversed for the same reason. the bottom and left strips keep their face order. the `face` field is row-major, so the whole last layer is a 9-cell grid plus four 3-cell strips, 21 visible stickers per case.

for OLL i compared the 9-bit top pattern and the 12-bit side pattern as booleans: yellow versus not yellow. a whole-cube rotation around the vertical axis is a symmetry of the case. in the diagram it rotates the 3x3 top grid and cyclically shifts the four side strips. checking the four rotations closes that gap.

PLL needed one more allowance. the top face is uniform, so the 12 side stickers encode the permutation of the four corners and four edges. a rotation still cyclically shifts the strips, but it also relabels which face color appears on which side. so the comparison had to allow the color relabeling that comes with each rotation. with that normalization, each diagram matched exactly one case in the 21-case PLL list.

## 4. Exploitation / Solution

the extraction produced ten patterns. i sampled the center of each sticker cell in the sheet, mapped the six colors to letters, and read the faces in the order above. my shorthand is `Y` yellow, `X` gray, `R` red, `O` orange, `B` blue, `G` green, and the four strips are in clockwise order from the top.

```text
cube  top face       top  right  bottom  left
1     YYY/YYY/YYY     GOB  OBG    RRR     OGB
2     XXX/XYX/XXX     XYX  YYY    XYX     YYY
3     YYY/YYY/YYY     BGO  GRB    GOO     RBR
4     XYX/YYY/YYX     YXX  YXX    XXY     XXX
5     YYY/YYY/YYY     OBO  GOR    GGB     BRR
6     XXX/XYX/YXX     YYX  YYX    XYY     XYX
7     YYY/YYY/YYY     BGB  ORO    GBG     ROR
8     YXY/XYY/XYX     XYX  XXX    YXY     XYX
9     YYY/YYY/YYY     OGG  RRR    OOB     BBG
10    XXY/XYY/XYY     YYX  XXX    YXX     XYX
```

cube 2 was the OLL check i could follow by eye. the letters in the reference views are the cube model's face colors (`U`, `R`, `F`, `D`, `L`, `B`). the reference view for OLL 1 has face `BLFBUFRRR`, which becomes `XXX/XYX/XXX` when `U` maps to yellow and every other face letter maps to gray. its strips are top `LUL`, right `UUU`, bottom `FUB`, left `UUU`, which become `XYX`, `YYY`, `XYX`, `YYY`. that is exactly the cube 2 row. the only yellow top sticker is the center, and the two yellow pairs sit on opposite side strips.

cube 7 was the PLL check. the H perm swaps opposite edges, `UF` with `UB` and `UL` with `UR`, while leaving all four corners in place. on the `F` face's top row, the left and right stickers belong to the solved `UFL` and `UFR` corners, so they still show `F`; the middle sticker belongs to the `UF` edge, which has moved to `UB`, so it shows `B`. the `F` row is therefore `FBF`. the same argument gives `BFB` on the back, `LRL` on the left, and `RLR` on the right. matching the challenge colors, front is green, back is blue, left is red, right is orange, so the four rows are bottom `GBG`, top `BGB`, left `ROR`, right `ORO`. that is exactly the cube 7 strip set.

matching each row against the reference cases gave these identifiers, reading left to right on each row.

```text
F   1   Ga   27   Aa
3   H   41   Ja   32
```

joining the top row first gave `F1Ga27Aa`. the bottom row gave `3H41Ja32`. putting the two together gave `F1Ga27Aa3H41Ja32`.

## 5. Flag

i went back through all ten matches against the cube sheet before committing to the string. then i joined the identifiers from the top row followed by the bottom row and wrapped the result in the event format. the verified value is:

```text
RAIJIN{F1Ga27Aa3H41Ja32}
```

## 6. Lessons Learned

the alternation between OLL and PLL diagrams was what made the set manageable. next time i would label the ten cubes left to right before matching, since the final string depends on the row order. the pitfall was treating the PLL colors as fixed face labels. the diagrams are drawn from different angles, so a rotation changes which color sits on which strip. normalizing the rotation before comparing the permutation pattern fixed that.

strip reversals were the other easy mistake. the top and right strips are read from outside their faces, so a naive left-to-right read swaps two side colors and can turn a valid case into a near miss. the OLL 1 check caught it because the center-only pattern was easy to verify by eye.

i did not test matching the cases by eye against a printed OLL/PLL chart. the program kept the four rotations consistent and was faster to check. i also skipped reconstructing the cube moves by hand from the algorithms; the reference views were enough.

## 7. References

- [cfop-tracker](https://github.com/linluiben/cfop-tracker), the OLL/PLL case list and cube model used to build the reference views
- [Python](https://www.python.org/), used for the sticker extraction and comparison
