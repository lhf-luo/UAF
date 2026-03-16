#ifndef FIELD_SENSITIVE_ALIAS_H
#define FIELD_SENSITIVE_ALIAS_H

#include <llvm/IR/Instruction.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/IntrinsicInst.h>
#include <llvm/IR/DebugInfo.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/Function.h>
#include <llvm/Support/raw_ostream.h>  
#include <llvm/IR/InstrTypes.h> 
#include <llvm/IR/BasicBlock.h> 
#include <llvm/IR/Operator.h>
#include <llvm/IR/Constants.h>
#include <map> 
#include <set>
#include <vector> 
#include <iostream>
#include <list>

#include "Analyzer.h"
#include "Common.h"

using namespace llvm;
using namespace std;


struct AliasNode {
    set<Value*> aliasclass;

    void insert(Value* V){
        aliasclass.insert(V);
    }
    int count(Value* V){
        return aliasclass.count(V);
    }
};

struct AliasContext {
    map<Value*, AliasNode*> NodeMap;
    set<Function*> AnalyzedFuncSet;

    map<AliasNode*, map<int,AliasNode*>> ToNodeMap; 
    map<AliasNode*, map<int,AliasNode*>> FromNodeMap;

};


StringRef getCalledFuncName(CallInst *CI);
void analyzeFunction(Function* F, AliasContext *aliasCtx, GlobalContext *Ctx, bool handle_const = true);
void HandleInst(Instruction* I, AliasContext *aliasCtx, GlobalContext *Ctx, bool handle_const=true);
bool isUselessInst(Instruction* I, GlobalContext *Ctx);
void HandleOperator(Value* v, AliasContext *aliasCtx);
void HandleGEP(GEPOperator* GEP, AliasContext *aliasCtx);
bool checkValidStructName(Type *Ty);
AliasNode* getNode(Value *V, AliasContext *aliasCtx);
void HandleMove(Value* v1, Value* v2, AliasContext *aliasCtx);
bool checkNodeConnectivity(AliasNode* node1, AliasNode* node2, AliasContext *aliasCtx);
void HandleAlloc(AllocaInst* ALI, AliasContext *aliasCtx);
void HandleStore(StoreInst* STI, AliasContext *aliasCtx, bool handle_const);
void HandleStore(Value* vop, Value* pop, AliasContext *aliasCtx, bool handle_const);
void HandleLoad(LoadInst* LI, AliasContext *aliasCtx);
void HandleCai(CallInst* CAI, AliasContext *aliasCtx, GlobalContext *Ctx);
std::string stripFuncNameSuffix(std::string funcName);
int getContainerOfIndex(GEPOperator *GEP, Value *&OuterV, Value *&InnerV);
void mergeNode(AliasNode* n1, AliasNode* n2, AliasContext *aliasCtx);
Value* getBasePointer(Value *V);
vector<int> extractFieldPathFromValue(Value *V);
bool fieldPathsOverlap(const vector<int> &path1, const vector<int> &path2);
bool getGEPLayerIndex(GEPOperator *GEP, int &Index);
#endif