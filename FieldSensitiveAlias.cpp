#include "include/FieldSensitiveAlias.h"
#include <llvm/IR/InlineAsm.h>
#include <llvm/IR/InstIterator.h>

using namespace llvm;



//over
std::string stripFuncNameSuffix(std::string funcName) {
    size_t dotPos = funcName.find('.');
    if (dotPos != std::string::npos) {
        return funcName.substr(0, dotPos);
    }
    return funcName;
}

//over
StringRef getCalledFuncName(CallInst *CI) {
    Value* V = CI->getCalledOperand();
    assert(V);
    if (InlineAsm *IA = dyn_cast<InlineAsm>(V))
        return StringRef(IA->getAsmString());
    User *UV = dyn_cast<User>(V);
    if (UV && UV->getNumOperands() > 0) {
        Value *VUV = UV->getOperand(0);
        return VUV->getName();
    }
    return V->getName();
}

//over
void analyzeFunction(Function* F, AliasContext *aliasCtx, GlobalContext *Ctx, bool handle_const){
    if(!F)
        return;
    
    if(aliasCtx->AnalyzedFuncSet.count(F))
        return;

    for (inst_iterator i = inst_begin(F), ei = inst_end(F); i != ei; ++i) {
        Instruction *iInst = dyn_cast<Instruction>(&*i);
        HandleInst(iInst, aliasCtx, Ctx, handle_const);
    }
    aliasCtx->AnalyzedFuncSet.insert(F);

}

//over
void HandleInst(Instruction* I, AliasContext *aliasCtx, GlobalContext *Ctx, bool handle_const){
    if(isUselessInst(I, Ctx))
        return;

    int opnum = I->getNumOperands();
    for(int i = 0; i < I->getNumOperands(); i++){
        Value* op = I->getOperand(i);
        HandleOperator(op, aliasCtx);
    }

    
    AllocaInst* ALI = dyn_cast<AllocaInst>(I);
    if(ALI){
        HandleAlloc(ALI, aliasCtx);
        return;
    }
    StoreInst *STI = dyn_cast<StoreInst>(I);
    if(STI){
        HandleStore(STI, aliasCtx, handle_const);
        return;
    }

    LoadInst* LI = dyn_cast<LoadInst>(I);
    if(LI){
        HandleLoad(LI, aliasCtx);
        return;
    }

    GEPOperator *GEP = dyn_cast<GEPOperator>(I);
    if(GEP){
        HandleGEP(GEP, aliasCtx);
        return;
    }

    BitCastInst *BCI = dyn_cast<BitCastInst>(I);
    ZExtInst *ZEXI = dyn_cast<ZExtInst>(I);
    SExtInst *SEXI = dyn_cast<SExtInst>(I);
    TruncInst *TRUI = dyn_cast<TruncInst>(I);
    IntToPtrInst *ITPI = dyn_cast<IntToPtrInst>(I);
    PtrToIntInst *PTII = dyn_cast<PtrToIntInst>(I);
    if(BCI || ZEXI || SEXI || TRUI || ITPI || PTII){
        auto op = I->getOperand(0);
        HandleMove(I, op, aliasCtx);
        return;
    }

    PHINode *PHI = dyn_cast<PHINode>(I);
    if(PHI){
        for (unsigned i = 0, e = PHI->getNumIncomingValues(); i != e; ++i){
            Value *IV = PHI->getIncomingValue(i);
            HandleMove(I, IV, aliasCtx);
        }
        return;
    }

    SelectInst *SLI = dyn_cast<SelectInst>(I);
    if(SLI){
        auto TV = SLI->getTrueValue();
        auto FV = SLI->getFalseValue();
        HandleMove(I, TV, aliasCtx);
        HandleMove(I, FV, aliasCtx);
        return;
    }

    CallInst *CAI = dyn_cast<CallInst>(I);
    if(CAI){
        HandleCai(CAI, aliasCtx, Ctx);
        return;
    }

    ReturnInst *RI = dyn_cast<ReturnInst>(I);
    if(RI){
        Value* return_v = RI->getReturnValue();
        if(return_v == NULL)
            return;
        
        if(isa<ConstantData>(return_v))
            return;
            
        HandleMove(I, return_v, aliasCtx);
    }
}

//over
void HandleCai(CallInst* CAI, AliasContext *aliasCtx, GlobalContext *Ctx){

    

    if(getNode(CAI, aliasCtx) == NULL){

        AliasNode* node = new AliasNode();

        node->insert(CAI);

        aliasCtx->NodeMap[CAI] = node;

    }
    for (User::op_iterator OI = CAI->op_begin(), OE = CAI->op_end(); OI != OE; ++OI) {

        if(getNode(*OI, aliasCtx) == NULL){

            AliasNode* node = new AliasNode();

            node->insert(*OI);

            aliasCtx->NodeMap[*OI] = node;

        }

    }
}
//over
void HandleLoad(LoadInst* LI, AliasContext *aliasCtx){
    
    AliasNode* node1 = getNode(LI, aliasCtx);
    if(node1 == NULL){
        node1 = new AliasNode();
        node1->insert(LI);
        aliasCtx->NodeMap[LI] = node1;
    }

    Value* op = LI->getOperand(0);
    AliasNode* node2 = getNode(op, aliasCtx);
    if(node2 == NULL){
        node2 = new AliasNode();
        node2->insert(op);
        aliasCtx->NodeMap[op] = node2;
    }

    //node2 has pointed to some nodes
    if(aliasCtx->ToNodeMap.count(node2)){

        auto node2_toNodeMap = aliasCtx->ToNodeMap[node2];
        if(node2_toNodeMap.count(-1)){
            mergeNode(node1 ,node2_toNodeMap[-1], aliasCtx);
            goto end;
        }
    }
    //For load, this usually does not happen
    if(aliasCtx->FromNodeMap.count(node1)){

        auto node1_fromNodeMap = aliasCtx->FromNodeMap[node1];
        if(node1_fromNodeMap.count(-1)){
            mergeNode(node1_fromNodeMap[-1], node2, aliasCtx);
            goto end;
        }
    }

    aliasCtx->ToNodeMap[node2][-1] = node1;
    aliasCtx->FromNodeMap[node1][-1] = node2;

end:
    return;
}

//over
void HandleStore(StoreInst* STI, AliasContext *aliasCtx, bool handle_const){
    Value* vop = STI->getValueOperand(); //v1
    Value* pop = STI->getPointerOperand(); //v2
    HandleStore(vop, pop, aliasCtx, handle_const);
}

//over
void HandleStore(Value* vop, Value* pop, AliasContext *aliasCtx, bool handle_const){
    if(handle_const){
        if(isa<ConstantData>(vop)){
            return;
        }

        if(ConstantExpr *CE = dyn_cast<ConstantExpr>(vop)){
            return;
        }
    }

    AliasNode* node1 = getNode(vop, aliasCtx);
    if(node1 == NULL){
        node1 = new AliasNode();
        node1->insert(vop);
        aliasCtx->NodeMap[vop] = node1;
    }

    AliasNode* node2 = getNode(pop, aliasCtx);
    if(node2 == NULL){
        node2 = new AliasNode();
        node2->insert(pop);
        aliasCtx->NodeMap[pop] = node2;
    }

    if(checkNodeConnectivity(node1, node2, aliasCtx)){
        return;
    }
    if(aliasCtx->ToNodeMap.count(node2)){
        auto node2_toNodeMap = aliasCtx->ToNodeMap[node2];
        if(node2_toNodeMap.count(-1)){
            mergeNode(node1 ,node2_toNodeMap[-1], aliasCtx);
            goto end;
        }
    }
    if(aliasCtx->FromNodeMap.count(node1)){

        auto node1_fromNodeMap = aliasCtx->FromNodeMap[node1];
        if(node1_fromNodeMap.count(-1)){
            mergeNode(node1_fromNodeMap[-1], node2, aliasCtx);
            goto end;
        }
    }

    aliasCtx->ToNodeMap[node2][-1] = node1;
    aliasCtx->FromNodeMap[node1][-1] = node2;
end:
    return;
}

//over
void HandleAlloc(AllocaInst* ALI, AliasContext *aliasCtx){ 
    if(getNode(ALI, aliasCtx) == NULL){
        AliasNode* node = new AliasNode();
        node->insert(ALI);
        aliasCtx->NodeMap[ALI] = node;
    }
}

//over
int getContainerOfIndex(GEPOperator *GEP, Value *&OuterV, Value *&InnerV){
    if(!GEP)
        return -1;

    unsigned indice_num = GEP->getNumIndices();
    if(indice_num != 1){
        return -1;
    }

    Type *PTy = GEP->getPointerOperand()->getType();
    if(!PTy->isPointerTy())
        return -1;

    Type *Ty = GEP->getSourceElementType();
    int Idx;

    if(Ty->isIntegerTy(8) && GEP->hasAllConstantIndices()){
        User::op_iterator ie = GEP->idx_end();
        ConstantInt *ConstI = dyn_cast<ConstantInt>((--ie)->get());
        Idx = ConstI->getSExtValue();
        if(Idx > 0){
            return -1;
        }
        GetElementPtrInst *GEPInst;
        if(isa<GetElementPtrInst>(GEP)){
            GEPInst = dyn_cast<GetElementPtrInst>(GEP);
        }else{
            return -1;
        }

        Module *M = GEPInst->getModule();
        DataLayout DL = M->getDataLayout();
        
        Instruction* pre_1 = GEPInst->getPrevNonDebugInstruction();
        if(!pre_1 || !isa<LoadInst>(pre_1)){
            return -1;
        }

        Instruction* pre_2 = pre_1->getPrevNonDebugInstruction();
        if(!pre_2 || !isa<StoreInst>(pre_2)){
            return -1;
        }

        Instruction* pre_BCI;
        Instruction* pre_3 = pre_2->getPrevNonDebugInstruction();
        if(!pre_3 || !isa<BitCastInst>(pre_3)){
            return -1;
        }

        pre_BCI = dyn_cast<BitCastInst>(pre_3);
        Value *ToV = pre_BCI;
        Value *FromV = pre_BCI->getOperand(0);
        Type *ToTy = ToV->getType();
        Type *FromTy = FromV->getType();

        if(!ToTy->isPointerTy()){
            return -1;
        }
        ToTy = ToTy->getPointerElementType();
        if(!ToTy->isIntegerTy(8)){
            return -1;
        }
        if(!FromTy->isPointerTy()){
            return -1;
        }

        FromTy = FromTy->getPointerElementType();
        if(!FromTy->isStructTy()){
            return -1;
        }

        if(!checkValidStructName(FromTy)){
            return -1;
        }
        InnerV = FromV;
        StructType *InnerTy = dyn_cast<StructType>(FromTy);

        Instruction* next_BCI;
        Instruction* next_1 = GEPInst->getNextNonDebugInstruction();
        
        if(!next_1 || !isa<BitCastInst>(next_1)){
            return -1;
        }
        next_BCI = dyn_cast<BitCastInst>(next_1);
        Value *next_ToV = next_BCI;
        Value *next_FromV = next_BCI->getOperand(0);
        Type *next_ToTy = next_ToV->getType();
        Type *next_FromTy = next_FromV->getType();
        if(!next_ToTy->isPointerTy()){
            return -1;   
        }
        next_ToTy = next_ToTy->getPointerElementType();
        if(!next_ToTy->isStructTy()){
            return -1;
        }
        if(!checkValidStructName(next_ToTy)){
            return -1;
        }
        if(!next_FromTy->isPointerTy()){
            return -1;
        }
        next_FromTy = next_FromTy->getPointerElementType();
        if(!next_FromTy->isIntegerTy(8)){
            return -1;
        }
        OuterV = next_FromV;
        StructType *OuterTy = dyn_cast<StructType>(next_ToTy);


        Instruction* next_2 = next_BCI->getNextNonDebugInstruction();
        if(!next_2 || !isa<StoreInst>(next_2)){
            return -1;
        }
        Instruction* next_3 = next_2->getNextNonDebugInstruction();
        if(!next_3 || !isa<LoadInst>(next_3)){
            return -1;
        }
        Instruction* next_4 = next_3->getNextNonDebugInstruction();
        if(!next_4 || !isa<StoreInst>(next_4)){
            return -1;
        }

        for(unsigned i = 0; i < OuterTy->getNumElements(); i++){
            Type *subTy = OuterTy->getElementType(i);
            if(subTy == InnerTy){
                int offset = DL.getStructLayout(OuterTy)->getElementOffset(i);
                if (offset + Idx == 0) { 
                    return i;
                }
            }
        }
    }
    return -1;
}

//over
bool checkValidStructName(Type *Ty){
    if(Ty->isStructTy()){
        StructType* STy = dyn_cast<StructType>(Ty);
        if(STy->isLiteral()){
            return false;
        }
        else{
            return true;
        }
    }
    else{
        return false;
    }
}

//over
bool getGEPLayerIndex(GEPOperator *GEP, int &Index){
    Type *PTy = GEP->getPointerOperand()->getType();
    if(!PTy->isPointerTy())
        return false;

    Type *Ty = PTy->getPointerElementType();

    Type* BTy;
    int Idx;

    if (Ty->isStructTy() && GEP->hasAllConstantIndices()){
        BTy = Ty;
        User::op_iterator ie = GEP->idx_end();
        ConstantInt *ConstI = dyn_cast<ConstantInt>((--ie)->get());
        Idx = ConstI->getSExtValue();

        if(Idx < 0)
            return false;

        if(!checkValidStructName(Ty))
            return false;
        
        unsigned indice_num = GEP->getNumIndices();
        ConstantInt *ConstI_first = dyn_cast<ConstantInt>(GEP->idx_begin()->get());
        int Idx_first = ConstI_first->getSExtValue();
        
        if(Idx_first != 0 && indice_num>=2){
            if(Ty->isStructTy()){
                return false;
            }
        }

        if(indice_num < 2)
            return false;

        Index = Idx;
        return true;
    }
    else if(Ty->isStructTy() || Ty->isArrayTy()){
        Index = 99;
        return true;
    }
    return false;
}

//over
AliasNode* getNode(Value *V, AliasContext *aliasCtx){
    if (!V) return NULL;
    ConstantData *Ct = dyn_cast<ConstantData>(V);
    if(Ct){
        return NULL;
    }

    if(aliasCtx->NodeMap.count(V))
        return aliasCtx->NodeMap[V];

    return NULL;
};

//over
void mergeNode(AliasNode* n1, AliasNode* n2, AliasContext *aliasCtx){
    if(n1 == n2)    
        return;

    for(auto it = n1->aliasclass.begin(); it != n1->aliasclass.end(); it++){
        Value* v = *it;
        n2->insert(v);
        aliasCtx->NodeMap[v] = n2;
    }
    n1->aliasclass.clear();
    if(aliasCtx->ToNodeMap.count(n1)){
        auto n1_toNodeMap = aliasCtx->ToNodeMap[n1];
        if(aliasCtx->ToNodeMap.count(n2)){
            auto n2_toNodeMap = aliasCtx->ToNodeMap[n2];
            for(auto n1_pair : n1_toNodeMap){
                int n1_edge = n1_pair.first;
                AliasNode* n1_toNode= n1_pair.second;
                if(n2_toNodeMap.count(n1_edge)){
                    AliasNode* n2_toNode = n2_toNodeMap[n1_edge];
                    if(n1_toNode != n2_toNode){
                        aliasCtx->ToNodeMap[n1].erase(n1_edge);
                        aliasCtx->ToNodeMap[n2].erase(n1_edge);
                        aliasCtx->FromNodeMap[n1_toNode].erase(n1_edge);
                        aliasCtx->FromNodeMap[n2_toNode].erase(n1_edge);
                        mergeNode(n1_toNode, n2_toNode, aliasCtx);
                        aliasCtx->ToNodeMap[n2][n1_edge] = n2_toNode;
                        aliasCtx->FromNodeMap[n2_toNode][n1_edge] = n2;
                    }
                }else{
                    aliasCtx->ToNodeMap[n1].erase(n1_edge);
                    aliasCtx->ToNodeMap[n2][n1_edge] = n1_toNode;
                    aliasCtx->FromNodeMap[n1_toNode][n1_edge] = n2;
                }

            }

        }else{
            aliasCtx->ToNodeMap.erase(n1);
            aliasCtx->ToNodeMap[n2] = n1_toNodeMap;
            for(auto n: n1_toNodeMap){
                aliasCtx->FromNodeMap[n.second][n.first] = n2;
            }
        }
    }
    
    if(aliasCtx->FromNodeMap.count(n1)){
        auto n1_fromNodeMap = aliasCtx->FromNodeMap[n1];
        //Both n1 and n2 have previous(from) nodes
        if(aliasCtx->FromNodeMap.count(n2)){
            auto n2_fromNodeMap = aliasCtx->FromNodeMap[n2];
            for(auto n1_pair : n1_fromNodeMap){
                int n1_edge = n1_pair.first;
                AliasNode* n1_fromNode = n1_pair.second;
                if(n1_edge == -1){
                    //merge the same edge : * edge
                    if(n2_fromNodeMap.count(n1_edge)) { 
                        AliasNode* n2_fromNode = n2_fromNodeMap[n1_edge];
                        if(n1_fromNode != n2_fromNode){
                            aliasCtx->FromNodeMap[n1].erase(n1_edge);
                            aliasCtx->FromNodeMap[n2].erase(n1_edge);
                            aliasCtx->ToNodeMap[n1_fromNode].erase(n1_edge);
                            aliasCtx->ToNodeMap[n2_fromNode].erase(n1_edge);
                            mergeNode(n1_fromNode, n2_fromNode, aliasCtx);
                            aliasCtx->FromNodeMap[n2][n1_edge] = n2_fromNode;
                            aliasCtx->ToNodeMap[n2_fromNode][n1_edge] = n2;
                        }
                    }
                    //n1 has, but n2 has no such edge, merge the edge
                    else{
                        aliasCtx->FromNodeMap[n1].erase(n1_edge);
                        aliasCtx->FromNodeMap[n2][n1_edge] = n1_fromNode;
                        aliasCtx->ToNodeMap[n1_fromNode][n1_edge] = n2;
                    }
                }
                //The previous edge is not *, just add them to the graph
                else{
                    aliasCtx->FromNodeMap[n1].erase(n1_edge);
                    aliasCtx->FromNodeMap[n2][n1_edge] = n1_fromNode;
                    aliasCtx->ToNodeMap[n1_fromNode][n1_edge] = n2;
                }
            }
        }
        //n2 has no pre node
        else{
            aliasCtx->FromNodeMap.erase(n1);
            aliasCtx->FromNodeMap[n2] = n1_fromNodeMap;
            for(auto m: n1_fromNodeMap)
                aliasCtx->ToNodeMap[m.second][m.first] = n2;
        }
    }
}

//over
void HandleGEP(GEPOperator* GEP, AliasContext *aliasCtx){
    int idx = 0;
    Value* v2;
    Value* v1;

    bool flag1 = false;
    bool flag2 = false;
    idx = getContainerOfIndex(GEP, v2, v1);
    
    if(idx >= 0){
        flag1 = true;
    }else if(getGEPLayerIndex(GEP, idx)){
        flag2 = true;
        v2 = GEP->getPointerOperand();
        v1 = GEP;
    }
    
    if(flag1 || flag2){
        AliasNode* node2 = getNode(v2, aliasCtx);
        if(node2 == NULL){
            node2 = new AliasNode();
            node2->insert(v2);
            aliasCtx->NodeMap[v2] = node2;
        }

        AliasNode* node1 = getNode(v1, aliasCtx);
        if(node1 == NULL){
            node1 = new AliasNode();
            node1->insert(v1);
            aliasCtx->NodeMap[v1] = node1;
        }

        if(aliasCtx->ToNodeMap.count(node2)){
            auto node2_toNodeMap = aliasCtx->ToNodeMap[node2];
            if(node2_toNodeMap.count(idx)){
                mergeNode(node1 ,node2_toNodeMap[idx], aliasCtx);
                goto end;
            }
        }
        aliasCtx->ToNodeMap[node2][idx] = node1;
        aliasCtx->FromNodeMap[node1][idx] = node2;

    }else{
        int idx = 99;
        v2 = GEP->getPointerOperand();
        v1 = GEP;

        AliasNode* node2 = getNode(v2, aliasCtx);
        if(node2 == NULL){
            node2 = new AliasNode();
            node2->insert(v2);
            aliasCtx->NodeMap[v2] = node2;
        }

        AliasNode* node1 = getNode(v1, aliasCtx);
        if(node1 == NULL){
            node1 = new AliasNode();
            node1->insert(v1);
            aliasCtx->NodeMap[v1] = node1;
        }

        if(aliasCtx->ToNodeMap.count(node2)){
            auto node2_toNodeMap = aliasCtx->ToNodeMap[node2];
            if(node2_toNodeMap.count(idx)){
                mergeNode(node1 ,node2_toNodeMap[idx], aliasCtx);
                goto end;
            }
        }

        aliasCtx->ToNodeMap[node2][idx] = node1;
        aliasCtx->FromNodeMap[node1][idx] = node2;
    }
end:
    return;
}

//over
bool checkNodeConnectivity(AliasNode* node1, AliasNode* node2, AliasContext *aliasCtx){
    if(!node1 || !node2)
        return false;

    list<AliasNode *>LN;
    LN.push_back(node1);
    set<AliasNode *> PN; //Global value set to avoid loop
    PN.clear();
    while (!LN.empty()){
        AliasNode *CN = LN.front();
        LN.pop_front();

        if (PN.find(CN) != PN.end()){
            continue;
        }
        PN.insert(CN);

        if(CN == node2)
            return true;
        
        if(aliasCtx->ToNodeMap.count(CN)){
            for(auto n : aliasCtx->ToNodeMap[CN]){
                if(n.first == -1)
                    LN.push_back(n.second);
            }
        }

        if(aliasCtx->FromNodeMap.count(CN)){
            for(auto m : aliasCtx->FromNodeMap[CN]){
                if(m.first == -1){
                    LN.push_back(m.second);
                }
                
            }
        }
    }

    return false;
}

//over
void HandleMove(Value* v1, Value* v2, AliasContext *aliasCtx){
    AliasNode* node2 = getNode(v2, aliasCtx);
    if(node2 == NULL){
        node2 = new AliasNode();
        node2->insert(v2);
        aliasCtx->NodeMap[v2] = node2;
    }


    AliasNode* node1 = getNode(v1, aliasCtx);
    if(node1 == NULL){
        node2->insert(v1);
        aliasCtx->NodeMap[v1] = node2;
        return;
    }

    if(node1 == node2)
        return;

    if(checkNodeConnectivity(node1, node2, aliasCtx)){
        return;
    }
    mergeNode(node1, node2, aliasCtx);
}

//over
void HandleOperator(Value* v, AliasContext *aliasCtx){

    GEPOperator *GEPO = dyn_cast<GEPOperator>(v);
    if(GEPO){
        HandleGEP(GEPO, aliasCtx);
        HandleOperator(GEPO->getOperand(0), aliasCtx);
    }

    BitCastOperator *CastO = dyn_cast<BitCastOperator>(v);
    if(CastO){
        HandleMove(CastO, CastO->getOperand(0), aliasCtx);
        HandleOperator(CastO->getOperand(0), aliasCtx);
    }

    PtrToIntOperator *PTIO = dyn_cast<PtrToIntOperator>(v);
    if(PTIO){
        HandleMove(PTIO, PTIO->getOperand(0), aliasCtx);
        HandleOperator(PTIO->getOperand(0), aliasCtx);
    }
}

//over
bool isUselessInst(Instruction* I, GlobalContext *Ctx){

    //Filter debug functions
    CallInst *CAI = dyn_cast<CallInst>(I);
    if(CAI){
        StringRef FName = getCalledFuncName(CAI);
        if(Ctx->DebugFuncs.count(FName.str())){
            return true;
        }
    }
    return false;
}

//over
Value* getBasePointer(Value *V){
    while (true) {
        if (GetElementPtrInst *GEP = dyn_cast<GetElementPtrInst>(V)) {
            V = GEP->getPointerOperand();
        } else if (BitCastInst *BC = dyn_cast<BitCastInst>(V)) {
            V = BC->getOperand(0);
        } else if (CastInst *CI = dyn_cast<CastInst>(V)) {
            V = CI->getOperand(0);
        } else {
            return V;
        }
    }
}

//over
vector<int> extractFieldPathFromValue(Value *V){
    vector<int> path;
    Value *current = V;
    
    int maxDepth = 5;
    int depth = 0;
    while (depth < maxDepth) {
        if (GetElementPtrInst *GEP = dyn_cast<GetElementPtrInst>(current)) {
            if (GEPOperator *GEPO = dyn_cast<GEPOperator>(GEP)) {
                int idx;
                if (getGEPLayerIndex(GEPO, idx)) {
                    path.insert(path.begin(), idx);  
                }
            }
            current = GEP->getPointerOperand();
        } 
        else if (BitCastInst *BC = dyn_cast<BitCastInst>(current)) {
            current = BC->getOperand(0);
        }
        else if (LoadInst *LI = dyn_cast<LoadInst>(current)) {
            path.insert(path.begin(), -1);
            current = LI->getPointerOperand();
        }
        else {
            break;
        }
        
        depth++;
    }
    
    return path;
}

//over
bool fieldPathsOverlap(const vector<int> &path1, const vector<int> &path2) {
    size_t minLen = min(path1.size(), path2.size());
    for (size_t i = 0; i < minLen; i++) {
        if (path1[i] == 99 || path2[i] == 99) {
            return true;
        }
        if (path1[i] != path2[i]) {
            return false;
        }
    }
    return true;
}