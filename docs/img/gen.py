import sys
out=sys.argv[1]
def mascot(tx=0,ty=0,s=1.0):
    claws=lambda x,y,d: ''.join(f'<line x1="{x+i*6-6}" y1="{y}" x2="{x+i*6-6+d*3}" y2="{y+7}" stroke="#1f4f4a" stroke-width="2.5" stroke-linecap="round"/>' for i in range(3))
    legs=''
    for y in (112,150,188):
        legs+=f'<rect x="30" y="{y}" width="40" height="26" rx="13" fill="#7cc8bb" stroke="#1f4f4a" stroke-width="4"/>'+claws(36,y+22,-1)
        legs+=f'<rect x="170" y="{y}" width="40" height="26" rx="13" fill="#7cc8bb" stroke="#1f4f4a" stroke-width="4"/>'+claws(204,y+22,1)
    return f'''<g transform="translate({tx},{ty}) scale({s})">
<ellipse cx="120" cy="248" rx="78" ry="9" fill="#0f172a" opacity="0.12"/>
{legs}
<rect x="52" y="52" width="136" height="192" rx="68" fill="#9fe0d4" stroke="#1f4f4a" stroke-width="4"/>
<path d="M60 128 Q120 142 180 128" fill="none" stroke="#5fae9f" stroke-width="3"/>
<path d="M56 168 Q120 182 184 168" fill="none" stroke="#5fae9f" stroke-width="3"/>
<path d="M58 206 Q120 220 182 206" fill="none" stroke="#5fae9f" stroke-width="3"/>
<circle cx="98" cy="96" r="15" fill="#fff" stroke="#1f4f4a" stroke-width="3"/>
<circle cx="142" cy="96" r="15" fill="#fff" stroke="#1f4f4a" stroke-width="3"/>
<circle cx="101" cy="99" r="8" fill="#0f172a"/><circle cx="145" cy="99" r="8" fill="#0f172a"/>
<circle cx="104" cy="95" r="3" fill="#fff"/><circle cx="148" cy="95" r="3" fill="#fff"/>
<ellipse cx="80" cy="118" rx="9" ry="5" fill="#f4a3b4" opacity="0.8"/><ellipse cx="160" cy="118" rx="9" ry="5" fill="#f4a3b4" opacity="0.8"/>
<circle cx="120" cy="120" r="9" fill="#7cc8bb" stroke="#1f4f4a" stroke-width="3"/><circle cx="120" cy="120" r="3.5" fill="#1f4f4a"/>
<path d="M120 146 L158 158 L158 190 Q158 222 120 238 Q82 222 82 190 L82 158 Z" fill="#7c3aed" stroke="#3b1d8f" stroke-width="4" stroke-linejoin="round"/>
<path d="M120 154 L150 164 L150 190 Q150 214 120 228" fill="none" stroke="#a78bfa" stroke-width="3" stroke-linecap="round"/>
<text x="120" y="207" text-anchor="middle" font-family="ui-monospace,Menlo,Consolas,monospace" font-weight="700" font-size="44" fill="#fff">#</text>
<ellipse cx="80" cy="186" rx="13" ry="10" fill="#7cc8bb" stroke="#1f4f4a" stroke-width="4"/>
<ellipse cx="160" cy="186" rx="13" ry="10" fill="#7cc8bb" stroke="#1f4f4a" stroke-width="4"/>
</g>'''
F='font-family="-apple-system,Segoe UI,Helvetica,Arial,sans-serif"'
M='font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace"'
open(out+'/mascot.svg','w').write(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 240 262" width="240" height="262" role="img" aria-label="Tardi, the PQM tardigrade mascot, holding a hash shield">{mascot()}</svg>\n')

banner=f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 300" width="960" height="300" role="img" aria-label="PQM: post-quantum package signing with a hash-based root of trust">
<defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#0f172a"/><stop offset="1" stop-color="#1e1b4b"/></linearGradient>
<pattern id="lat" width="28" height="28" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r="1.6" fill="#334155"/></pattern></defs>
<rect width="960" height="300" rx="20" fill="url(#bg)"/>
<rect width="960" height="300" rx="20" fill="url(#lat)" opacity="0.7"/>
{mascot(40,22,1.0)}
<text x="320" y="120" {F} font-weight="800" font-size="78" fill="#fff" letter-spacing="2">PQM</text>
<text x="320" y="162" {F} font-weight="600" font-size="26" fill="#5eead4">Post-quantum package signing</text>
<text x="320" y="196" {F} font-size="22" fill="#cbd5e1">with a hash-based root of trust</text>
<g {M} font-size="15" font-weight="600">
<rect x="320" y="222" width="150" height="34" rx="17" fill="#7c3aed"/><text x="395" y="244" text-anchor="middle" fill="#fff">SLH-DSA root</text>
<rect x="482" y="222" width="130" height="34" rx="17" fill="#0d9488"/><text x="547" y="244" text-anchor="middle" fill="#fff">ML-DSA-87</text>
<rect x="624" y="222" width="140" height="34" rx="17" fill="#2563eb"/><text x="694" y="244" text-anchor="middle" fill="#fff">ML-KEM-1024</text>
<rect x="776" y="222" width="140" height="34" rx="17" fill="#334155"/><text x="846" y="244" text-anchor="middle" fill="#e2e8f0">Rust · no_std</text>
</g>
</svg>
'''
open(out+'/banner.svg','w').write(banner)

# Figure 1: trust chain
def box(x,y,w,h,fill,stroke,title,lines,tcol="#0f172a"):
    s=f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="14" fill="{fill}" stroke="{stroke}" stroke-width="2.5"/>'
    ty=y+30 if lines else y+h/2+6
    s+=f'<text x="{x+w/2}" y="{ty}" text-anchor="middle" {F} font-weight="700" font-size="18" fill="{tcol}">{title}</text>'
    for i,l in enumerate(lines):
        s+=f'<text x="{x+w/2}" y="{y+56+i*22}" text-anchor="middle" {F} font-size="14.5" fill="#334155">{l}</text>'
    return s
def arrow(x1,y1,x2,y2,label="",col="#475569",dash=False):
    d=' stroke-dasharray="6 5"' if dash else ''
    s=f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{col}" stroke-width="2.5" marker-end="url(#ah)"{d}/>'
    if label: s+=f'<text x="{(x1+x2)/2}" y="{(y1+y2)/2-9}" text-anchor="middle" {F} font-size="13" font-style="italic" fill="{col}">{label}</text>'
    return s
def entry(x,y,seq,txt,col):
    return (f'<rect x="{x}" y="{y}" width="190" height="40" rx="8" fill="#fff" stroke="{col}" stroke-width="2"/>'
            f'<text x="{x+12}" y="{y+25}" {M} font-size="13.5" fill="#64748b">#{seq}</text>'
            f'<text x="{x+44}" y="{y+25}" {M} font-size="13.5" font-weight="600" fill="{col}">{txt}</text>')
fig1=f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1000 560" width="1000" height="560" role="img" aria-label="PQM trust chain: an SLH-DSA root signs a hash-chained key log, the log certifies ML-DSA-87 signing keys, those keys sign packages, and the installer verifies with only the root fingerprint">
<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0 L10 5 L0 10 z" fill="#475569"/></marker></defs>
<rect width="1000" height="560" rx="18" fill="#f8fafc"/>
<text x="40" y="48" {F} font-weight="800" font-size="24" fill="#0f172a">How PQM decides what to trust</text>
<text x="40" y="74" {F} font-size="15" fill="#475569">Two tiers of keys on different hardness assumptions. No classical algorithm anywhere in the chain.</text>
{box(40,110,210,150,"#ede9fe","#7c3aed","Root key",["SLH-DSA-SHAKE-256s","security: SHA-3 only","kept offline","signs key events only"])}
<rect x="300" y="100" width="250" height="290" rx="14" fill="#f1f5f9" stroke="#94a3b8" stroke-width="2"/>
<text x="425" y="130" text-anchor="middle" {F} font-weight="700" font-size="18" fill="#0f172a">Key log</text>
<text x="425" y="150" text-anchor="middle" {F} font-size="13" fill="#475569">append-only, hash-chained</text>
{entry(330,168,0,"add    key 1","#0d9488")}
{entry(330,236,1,"add    key 2","#0d9488")}
{entry(330,304,2,"revoke key 1","#dc2626")}
<line x1="425" y1="208" x2="425" y2="236" stroke="#64748b" stroke-width="2" marker-end="url(#ah)"/><text x="436" y="226" {M} font-size="11" fill="#64748b">SHA3(prev)</text>
<line x1="425" y1="276" x2="425" y2="304" stroke="#64748b" stroke-width="2" marker-end="url(#ah)"/><text x="436" y="294" {M} font-size="11" fill="#64748b">SHA3(prev)</text>
<text x="425" y="370" text-anchor="middle" {F} font-size="12.5" fill="#475569">every entry signed by the root</text>
{arrow(250,185,298,185,"signs")}
{box(600,110,170,110,"#ccfbf1","#0d9488","Key 2 ✓",["ML-DSA-87","active"])}
{box(600,240,170,110,"#fee2e2","#dc2626","Key 1 ✗",["ML-DSA-87","revoked"])}
{arrow(550,200,598,170)}<text x="574" y="232" text-anchor="middle" {F} font-size="13" font-style="italic" fill="#475569">certifies</text>
{arrow(550,320,598,295)}
{box(815,110,150,110,"#dcfce7","#16a34a","app-1.1.tgz",["signed by key 2","accepted ✓"])}
{box(815,240,150,110,"#fee2e2","#dc2626","evil-1.2.tgz",["signed by key 1","rejected ✗"])}
{arrow(770,165,813,165,"signs")}
{arrow(770,295,813,295)}
<rect x="40" y="430" width="925" height="112" rx="14" fill="#0f172a"/>
<text x="70" y="462" {F} font-weight="700" font-size="18" fill="#5eead4">Installer</text>
<text x="70" y="486" {F} font-size="14.5" fill="#cbd5e1">holds only a 32-byte root fingerprint. It replays the log, checks every root signature and hash link,</text>
<text x="70" y="506" {F} font-size="14.5" fill="#cbd5e1">then accepts a package only if the key that signed it is active.</text>
<text x="70" y="530" {M} font-size="14" fill="#fbbf24">$ pqm verify app.tgz --trust bundle --root &lt;fp&gt;</text>
<line x1="145" y1="430" x2="145" y2="262" stroke="#7c3aed" stroke-width="2.5" stroke-dasharray="6 5" marker-end="url(#ah)"/>
<text x="155" y="410" {F} font-size="13" font-style="italic" fill="#7c3aed">pins fingerprint</text>
</svg>
'''
open(out+'/trust-chain.svg','w').write(fig1)

# Figure 2: what if lattice crypto breaks
fig2=f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1000 400" width="1000" height="400" role="img" aria-label="If ML-DSA is broken, the hash-based SLH-DSA root still stands and can revoke and replace compromised signing keys">
<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0 L10 5 L0 10 z" fill="#475569"/></marker></defs>
<rect width="1000" height="400" rx="18" fill="#f8fafc"/>
<text x="40" y="48" {F} font-weight="800" font-size="24" fill="#0f172a">Why two hardness assumptions</text>
<text x="40" y="74" {F} font-size="15" fill="#475569">A break in lattice cryptography does not take the root with it.</text>
<rect x="40" y="100" width="440" height="270" rx="14" fill="#fff" stroke="#cbd5e1" stroke-width="2"/>
<text x="260" y="134" text-anchor="middle" {F} font-weight="700" font-size="18" fill="#0f172a">Single-key design</text>
{box(90,155,340,70,"#fee2e2","#dc2626","ML-DSA key ✗ broken",[])}
<text x="260" y="268" text-anchor="middle" {F} font-size="15" fill="#334155">An attacker can sign packages.</text>
<text x="260" y="292" text-anchor="middle" {F} font-size="15" fill="#334155">The only key that could announce a new key</text>
<text x="260" y="316" text-anchor="middle" {F} font-size="15" fill="#334155">is the broken one. Every installer must be</text>
<text x="260" y="340" text-anchor="middle" {F} font-size="15" fill="#334155">re-provisioned by hand.</text>
<rect x="520" y="100" width="440" height="270" rx="14" fill="#fff" stroke="#cbd5e1" stroke-width="2"/>
<text x="740" y="134" text-anchor="middle" {F} font-weight="700" font-size="18" fill="#0f172a">PQM two-tier design</text>
{box(570,150,340,62,"#ede9fe","#7c3aed","SLH-DSA root ✓ still sound",[])}
{arrow(740,212,740,236,"")}
<text x="752" y="230" {F} font-size="13" font-style="italic" fill="#7c3aed">revokes and replaces</text>
{box(570,238,340,62,"#fee2e2","#dc2626","ML-DSA keys ✗ broken",[])}
<text x="740" y="330" text-anchor="middle" {F} font-size="15" fill="#334155">Ship a new trust bundle. Installers keep the</text>
<text x="740" y="354" text-anchor="middle" {F} font-size="15" fill="#334155">same pinned root fingerprint and reject old keys.</text>
</svg>
'''
open(out+'/two-tiers.svg','w').write(fig2)
