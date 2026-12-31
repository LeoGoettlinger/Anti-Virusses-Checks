import struct, sys
# (Laenge, Name) fuer Opcodes ohne Variable
LEN = {
 0x00:(1,'nop'),0x01:(1,'aconst_null'),0x02:(1,'iconst_m1'),0x03:(1,'iconst_0'),0x04:(1,'iconst_1'),
 0x05:(1,'iconst_2'),0x06:(1,'iconst_3'),0x07:(1,'iconst_4'),0x08:(1,'iconst_5'),0x09:(1,'lconst_0'),
 0x0a:(1,'lconst_1'),0x0b:(1,'fconst_0'),0x0c:(1,'fconst_1'),0x0d:(1,'fconst_2'),0x0e:(1,'dconst_0'),
 0x0f:(1,'dconst_1'),0x10:(2,'bipush'),0x11:(3,'sipush'),0x12:(2,'ldc'),0x13:(3,'ldc_w'),0x14:(3,'ldc2_w'),
 0x15:(2,'iload'),0x16:(2,'lload'),0x17:(2,'fload'),0x18:(2,'dload'),0x19:(2,'aload'),
 0x36:(2,'istore'),0x37:(2,'lstore'),0x38:(2,'fstore'),0x39:(2,'dstore'),0x3a:(2,'astore'),
 0x84:(3,'iinc'),0x99:(3,'ifeq'),0x9a:(3,'ifne'),0x9b:(3,'iflt'),0x9c:(3,'ifge'),0x9d:(3,'ifgt'),
 0x9e:(3,'ifle'),0x9f:(3,'if_icmpeq'),0xa0:(3,'if_icmpne'),0xa1:(3,'if_icmplt'),0xa2:(3,'if_icmpge'),
 0xa3:(3,'if_icmpgt'),0xa4:(3,'if_icmple'),0xa5:(3,'if_acmpeq'),0xa6:(3,'if_acmpne'),0xa7:(3,'goto'),
 0xa8:(3,'jsr'),0xa9:(2,'ret'),0xb9:(5,'invokeinterface'),0xba:(5,'invokedynamic'),0xbb:(3,'new'),
 0xbc:(2,'newarray'),0xbd:(3,'anewarray'),0xc0:(3,'checkcast'),0xc1:(3,'instanceof'),
 0xc5:(4,'multianewarray'),0xc6:(3,'ifnull'),0xc7:(3,'ifnonnull'),0xc8:(5,'goto_w'),0xc9:(5,'jsr_w'),
}
for i in range(0x1a,0x2e): LEN[i]=(1,['iload','lload','fload','dload','aload'][(i-0x1a)//4]+'_%d'%((i-0x1a)%4))
for i in range(0x2e,0x36): LEN[i]=(1,['iaload','laload','faload','daload','aaload','baload','caload','saload'][i-0x2e])
for i in range(0x3b,0x4f): LEN[i]=(1,['istore','lstore','fstore','dstore','astore'][(i-0x3b)//4]+'_%d'%((i-0x3b)%4))
for i in range(0x4f,0x57): LEN[i]=(1,['iastore','lastore','fastore','dastore','aastore','bastore','castore','sastore'][i-0x4f])
OPS={0x60:'iadd',0x61:'ladd',0x62:'fadd',0x63:'dadd',0x64:'isub',0x65:'lsub',0x66:'fsub',0x67:'dsub',
 0x68:'imul',0x69:'lmul',0x6a:'fmul',0x6b:'dmul',0x6c:'idiv',0x6d:'ldiv',0x6e:'fdiv',0x6f:'ddiv',
 0x70:'irem',0x71:'lrem',0x72:'frem',0x73:'drem',0x74:'ineg',0x75:'lneg',0x76:'fneg',0x77:'dneg',
 0x78:'ishl',0x79:'lshl',0x7a:'ishr',0x7b:'lshr',0x7c:'iushr',0x7d:'lushr',0x7e:'iand',0x7f:'land',
 0x80:'ior',0x81:'lor',0x82:'ixor',0x83:'lxor',0x85:'i2l',0x86:'i2f',0x87:'i2d',0x88:'l2i',0x89:'l2f',
 0x8a:'l2d',0x8b:'f2i',0x8c:'f2l',0x8d:'f2d',0x8e:'d2i',0x8f:'d2l',0x90:'d2f',0x91:'i2b',0x92:'i2c',
 0x93:'i2s',0x94:'lcmp',0x95:'fcmpl',0x96:'fcmpg',0x97:'dcmpl',0x98:'dcmpg',0xac:'ireturn',
 0xad:'lreturn',0xae:'freturn',0xaf:'dreturn',0xb0:'areturn',0xb1:'return',0xb2:'getstatic',
 0xb3:'putstatic',0xb4:'getfield',0xb5:'putfield',0xb6:'invokevirtual',0xb7:'invokespecial',
 0xb8:'invokestatic',0xbe:'arraylength',0xbf:'athrow',0xc2:'monitorenter',0xc3:'monitorexit',0xc4:'wide'}
for o,n in OPS.items():
    if o in (0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,0xb8):
        LEN[o]=(3,n)
    else:
        LEN.setdefault(o,(1,n))

def dis(code, cp=None, base=0):
    out=[]; pc=0; n=len(code)
    names={}
    if cp is not None:
        for i,e in enumerate(cp):
            if e and e[0] in ('member','imember'):
                try:
                    ci,nti=e[1] if len(e)==4 else e[1] if False else e[2], e[-1]
                    cls=cp[e[2]][1]; nat=cp[e[3]]
                    names[i]=cp[cls][1].decode('utf8','replace') if False else None
                except Exception: pass
    while pc < n:
        op=code[pc]
        if op==0xaa:
            p=pc+1; p+= (4-(p%4))%4
            dflt=struct.unpack('>i',code[p:p+4])[0]; p+=4
            low=struct.unpack('>i',code[p:p+4])[0]; p+=4
            high=struct.unpack('>i',code[p:p+4])[0]; p+=4
            tg=[]
            for k in range(low,high+1):
                tg.append((k, pc+struct.unpack('>i',code[p:p+4])[0])); p+=4
            out.append((pc,'tableswitch %s default=%d'%(tg, pc+dflt)))
            pc=p; continue
        if op==0xab:
            p=pc+1; p+= (4-(p%4))%4
            dflt=struct.unpack('>i',code[p:p+4])[0]; p+=4
            np=struct.unpack('>i',code[p:p+4])[0]; p+=4
            tg=[]
            for _ in range(np):
                kk=struct.unpack('>i',code[p:p+4])[0]; off=struct.unpack('>i',code[p+4:p+8])[0]; p+=8
                tg.append((kk,pc+off))
            out.append((pc,'lookupswitch %s default=%d'%(tg, pc+dflt)))
            pc=p; continue
        ln,nm=LEN.get(op,(1,'?0x%02x'%op))
        extra=''
        if ln>1:
            if op in (0x10,0x15,0x16,0x17,0x18,0x19,0x36,0x37,0x38,0x39,0x3a,0xa9,0xbc):
                extra=' %d'%code[pc+1]
            elif op==0x11:
                extra=' %d'%struct.unpack('>h',code[pc+1:pc+3])[0]
            elif op==0x12:
                extra=' #%d'%code[pc+1]
            elif op in (0x13,0x14,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,0xb8,0xbb,0xbd,0xc0,0xc1):
                extra=' #%d'%struct.unpack('>H',code[pc+1:pc+3])[0]
            elif 0x99<=op<=0xa8:
                tgt=pc+struct.unpack('>h',code[pc+1:pc+3])[0]
                extra=' -> %d'%tgt
            elif op==0xc6 or op==0xc7:
                extra=' -> %d'%(pc+struct.unpack('>h',code[pc+1:pc+3])[0])
            elif op==0x84:
                extra=' %d, %d'%(code[pc+1], struct.unpack('>b',code[pc+2:pc+3])[0])
            elif op in (0xba,0xb9):
                extra=' #%d'%struct.unpack('>H',code[pc+1:pc+3])[0]
        out.append((pc,nm+extra)); pc+=ln
    return out

if __name__=='__main__':
    sys.path.insert(0,'/tmp')
    from jvm import Klass
    k=Klass(open(sys.argv[1],'rb').read())
    m=k.methods[(sys.argv[2],sys.argv[3])]
    for pc,ins in dis(m.code.code):
        print(f"{pc:5d} {ins}")
