
#include <llvm/Pass.h>
#include "llvm/IR/Instruction.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/Support/Debug.h"
#include <llvm/IR/Module.h>
#include "llvm/IR/Function.h"
#include "llvm/Support/raw_ostream.h"  
#include "llvm/IR/InstrTypes.h" 
#include "llvm/IR/BasicBlock.h" 
#include "llvm/Analysis/LoopInfo.h"
#include "llvm/Analysis/LoopPass.h"
#include <map> 
#include <set>
#include <algorithm>
#include <vector> 
#include <utility>
#include <iostream>
#include <fstream>
#include <bits/stdc++.h>
#include "llvm/IR/CFG.h" 
#include "llvm/Transforms/Utils/BasicBlockUtils.h" 
#include "llvm/IR/IRBuilder.h"

#include "llvm/IR/DebugInfo.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/Constants.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/Analysis/CallGraph.h"  
#include "llvm/IR/LegacyPassManager.h"
#include "llvm/IR/Operator.h"

#include "include/CallGraph.h"
#include "include/Common.h"
using namespace llvm;
using namespace std;

std::set<std::string> TypeNameSet;
std::string TyName;
bool AIFlag = false;
AllocaInst *RecordAI;
std::set<size_t>LayerNumSet;
int LayerNumArray[12] = {0,0,0,0,0,0,0,0,0,0,0,0};

//over
bool CallGraphPass::IsCompositeType(Type *Ty) {
	while (PointerType *PTy = dyn_cast<PointerType>(Ty)) {
		Ty = PTy->getPointerElementType();
	}
	if (Ty->isStructTy() || Ty->isArrayTy() || Ty->isVectorTy())
		return true;
	else 
		return false;
}

//over
std::string CallGraphPass::GetStructIdentity(StructType* STy){
    std::string STyID = "";
    for (Type* Ty : STy->elements()) {
		STyID += SingleType2String(Ty);
	}
    return STyID;
}

//over
std::string CallGraphPass::StructNameTrim(std::string sName) {
	std::size_t idx = sName.find_last_of('.');
	std::size_t check = sName.find_first_of('.');	
	
	// Literal structs are named as struct.num, do not remove .num
	// Identified structs may be named as struct.name.suffix, remove .suffix	
	if (idx != check) {
		std::string sNameTail = sName.substr(idx+1);
		std::string sNameHead = sName.substr(0, idx);		 		
		for (char c: sNameTail) {
			if (isdigit(c)) {
				continue;
			}
			else {
				return sName;
			}
		}
		return sNameHead;
	}
	else {
		return sName;
	}
}

//over
std::size_t CallGraphPass::FindEndOfStruct(std::string structstr){
    	std::size_t end = 0;
	    for (char c: structstr) {		
		if (c=='*' || c==',' || c=='(' || c==')') {
			break;
		}
		end++;
	}
	return end;
}

//over
std::string CallGraphPass::FirstLayerTrim(std::string fName){
    std::size_t idx, end;
	std::string clearName = "";
	std::string sName;
	std::string head, body, tail;
    while ((idx = fName.find("%struct")) != std::string::npos){
        end = FindEndOfStruct(fName.substr(idx));
        head = fName.substr(0,idx);
		tail = fName.substr(idx+end);
		sName = StructNameTrim(body);
		clearName = clearName + head + sName;
		fName = tail; 
    }
	clearName += fName;
	return clearName;
}

//over
std::string CallGraphPass::SingleType2String (Type *Ty){
    std::string TypeName;
    if (IsCompositeType(Ty)) {
        while (PointerType *PTy = dyn_cast<PointerType>(Ty)){
            Ty = PTy->getPointerElementType();
        }
        if (StructType* STy = dyn_cast<StructType>(Ty)) {
            TypeName = Ty->getStructName().str();
            if (TypeName.length() == 0){
                std::string STyID = GetStructIdentity(STy);
                if (StructIDNameMap.find(STyID) != StructIDNameMap.end()) {
                    TypeName = "NAMESET";
                    std::set<std::string> TyNameSet = StructIDNameMap[STyID];
                    TypeNameSet.clear();
                    TypeNameSet.insert(TyNameSet.begin(), TyNameSet.end());	
                }else{
                    TypeName = "struct.anon";
                }
            }

            TypeName = StructNameTrim(TypeName);
        }
        else if(Ty->isArrayTy()){
			TypeName = "array";
	 		std::string array_str;
			llvm::raw_string_ostream rso(array_str);
			Ty->print(rso);
            TypeName += FirstLayerTrim(rso.str());
        }
        else if (Ty->isVectorTy()) {	 
			//<N x type> 
			TypeName = "vector";
	 		std::string vector_str;
			llvm::raw_string_ostream rso(vector_str);
			Ty->print(rso);
	 		TypeName += FirstLayerTrim(rso.str());
	 	}
    }
    else{
    	std::string type_str;
		llvm::raw_string_ostream rso(type_str);
		Ty->print(rso);
 		TypeName = rso.str();
 		TypeName = FirstLayerTrim(TypeName);	
    }
    return TypeName;
}

//over
list<std::string> CallGraphPass::MLTypeName2List(std::string MLTypeName){
    std::string LayerName;
    list<std::string> LayerList;

    int i = 0;
    int j = 0;
    while ((i = MLTypeName.find("|", i)) != string::npos){
        LayerName = MLTypeName.substr(j, i-j);
        LayerList.push_back(LayerName);
        j = i+1;
        i++;  
    }
    LayerName = MLTypeName.substr(j, (MLTypeName.length()-j+1));
    LayerList.push_back(LayerName);
    return LayerList;
}

//over
void CallGraphPass::UpdateMLTypeFuncMap(std::string type, Function* F){
    //type  void(int,int)|struct1#1|struct2#2
    //F : a realy Function
    MLTypeFuncMap[stringHash(type)].insert(F);
    ReferMap[stringHash(type)] = type;

    std::string CumuType;
    list<std::string> typeList;
    typeList = MLTypeName2List(type);

    std::string FirstLayer = typeList.front();
    typeList.pop_front();

	if (!typeList.empty()) {	// >=2 layers		
		std::string SecondLayer = typeList.front();
		FirstMap[FirstLayer].insert(SecondLayer);
		//errs() << "Cumu Layer: " << FirstLayer << " 2nd Layer: " << SecondLayer << "\n";
		typeList.pop_front();
		
		if (!typeList.empty()) {	// >=3 layers
			CumuType = FirstLayer + "|" + SecondLayer;
			std::string ThirdLayer = typeList.front();
			SecondMap[CumuType].insert(ThirdLayer);
			//errs() << "Cumu Layer: " << CumuType << " 3rd Layer: " << ThirdLayer << "\n";
			typeList.pop_front();
		
			if (!typeList.empty()) {	// >=4 layers
				CumuType = CumuType + "|" + ThirdLayer;
				std::string FourthLayer = typeList.front();
				ThirdMap[CumuType].insert(FourthLayer);
				//errs() << "Cumu Layer: " << CumuType << " 4th Layer: " << FourthLayer << "\n";
				typeList.pop_front();
				
				if (!typeList.empty()) {	// >=5 layers
					CumuType = CumuType + "|" + FourthLayer;
					std::string FifthLayer = typeList.front();
					FourthMap[CumuType].insert(FifthLayer);
					//errs() << "Cumu Layer: " << CumuType << " 5th Layer: " << FifthLayer << "\n";
					typeList.pop_front();
					
					if (!typeList.empty()) {	// >=6 layers
						CumuType = CumuType + "|" + FifthLayer;
						std::string SixthLayer = typeList.front();
						FifthMap[CumuType].insert(SixthLayer);
						//errs() << "Cumu Layer: " << CumuType << " 6th Layer: " << SixthLayer << "\n";
						typeList.pop_front();
						
						if (!typeList.empty()) {	// >=7 layers
							CumuType = CumuType + "|" + SixthLayer;
							std::string SeventhLayer = typeList.front();
							SixthMap[CumuType].insert(SeventhLayer);
							//errs() << "Cumu Layer: " << CumuType << " 7th Layer: " << SeventhLayer << "\n";
							typeList.pop_front();
							
							if (!typeList.empty()) {	// Use & to repressent afterwards types
								CumuType = CumuType + "|" + SeventhLayer;
								SeventhMap[CumuType].insert("&");
								//errs() << "Cumu Layer: " << CumuType << " 8th Layer: " << "&" << "\n";
							}
						}
					}
				}
			}
		}
	}	


}

//over
void CallGraphPass::GVTypeFunctionRecord(GlobalVariable *GV, Function *F, Value *v, std::string FTyName){
    int offset;
	Value *PV;
	Type *vTy;
	std::string MLTypeName;
	std::string MLTypeName_backup;
	std::string STypeName;
	MLTypeName = FTyName;

    while (GVChildParentMap.find(v) != GVChildParentMap.end()){
        PV = GVChildParentMap[v];
        offset = GVChildParentOffsetMap[std::make_pair(v, PV)];
        v = PV;
        vTy = v->getType();
        STypeName = SingleType2String(vTy);
        if (STypeName != "NAMESET"){
            MLTypeName += "|" + STypeName + "#" + std::to_string(offset);

            UpdateMLTypeFuncMap(MLTypeName, F);	

            GVFuncMap[GV].insert(F);
            GVFuncTypeMap[make_pair(GV, F)] = MLTypeName;
        }
        else{
            MLTypeName_backup = MLTypeName;
            for (std::string TyName: TypeNameSet){
                MLTypeName = MLTypeName_backup;
                MLTypeName += "|" + TyName + "#" + std::to_string(offset);
                UpdateMLTypeFuncMap(MLTypeName, F);
                GVFuncMap[GV].insert(F);
                GVFuncTypeMap[make_pair(GV, F)] = MLTypeName;
            }
        }
    }
    return;
}

//over
void CallGraphPass::IterativeGlobalVariable(GlobalVariable *GVouter, GlobalVariable *GVinner, Value *v){
	int offset;
	Value* PV;
	std::string MLTypeName;	
	std::string MLTypeName_backup;
	std::string STypeName;

	FuncSet FS = GVFuncMap[GVinner];
	if (FS.empty()) {
		return;
	}
    for (auto F:FS){
        MLTypeName = GVFuncTypeMap[make_pair(GVinner, F)];//
        Type *vTy;
        Value *key = v;
        while (GVChildParentMap.find(key) != GVChildParentMap.end()){
            PV = GVChildParentMap[key];
            offset = GVChildParentOffsetMap[std::make_pair(key, PV)];
            key = PV;
            vTy = key->getType();
            STypeName = SingleType2String(vTy);
			if (STypeName != "NAMESET") {
				MLTypeName += "|" + STypeName + "#" + std::to_string(offset);
				
				// Record this type in MLTypeFuncMap
				UpdateMLTypeFuncMap(MLTypeName, F);	
		
				// Reserve info. for interative GV		
				GVFuncMap[GVouter].insert(F);
				GVFuncTypeMap[make_pair(GVouter, F)] = MLTypeName;
			}
            else {
				MLTypeName_backup = MLTypeName;
				for (std::string TyName: TypeNameSet) {
					MLTypeName = MLTypeName_backup;
					MLTypeName += "|" + TyName + "#" + std::to_string(offset);
					
					// Record this type in MLTypeFuncMap	
					UpdateMLTypeFuncMap(MLTypeName, F);
		
					// Reserve info. for interative GV		
					GVFuncMap[GVouter].insert(F);
					GVFuncTypeMap[make_pair(GVouter, F)] = MLTypeName;
				}
			}
        }	
    }

}

//over
bool CallGraphPass::isClassType(std::string SrcTyName) {
	if (SrcTyName.find("(%class.") != string::npos) {
		return true;	
	}
	return false;
}

//over
std::string CallGraphPass::StripClassType(std::string classTy) {
	if (classTy[0] == '%') {
		classTy = classTy.substr(1, (classTy.size()-1));	
	}
	while (classTy.back() == '*') {
		classTy = classTy.substr(0, (classTy.size()-1));
	}
	return classTy;
}

//over
std::string CallGraphPass::GenClassTyName(std::string SrcTyName) {
	std::string substr = "%class.";	
	int start = SrcTyName.find(substr);
	int end = SrcTyName.find(",", start);
	int flag = false;
	if (end == -1) {
		end= SrcTyName.find(")", start);
		flag = true;
	}

	std::string classTy = SrcTyName.substr(start, (end-start));
	classTy = StripClassType(classTy);	
	std::string funcTy1 = SrcTyName.substr(0, start);
	std::string funcTy2; 
	
	if (flag) {
		funcTy2 = ")*";
	}else{
		funcTy2 = SrcTyName.substr(end + 2, (SrcTyName.size() - end - 2));
    }
    std::string ClassTyName = funcTy1 + funcTy2 + "|" + classTy;
    return ClassTyName;
}

//over
void CallGraphPass::GlobalVariableAnalysis(GlobalVariable *GV, Constant *Ini){
    //errs() << "GV: " << GV->getName().str() << "\n";
    GVChildParentMap.clear();
	GVChildParentOffsetMap.clear();
    if (isa<ConstantAggregate>(Ini)){
        list<User *> IniList;
        IniList.push_back(Ini);
        while (!IniList.empty()){
			User *U = IniList.front();			
			IniList.pop_front();
			Type *UTy = U->getType();			
			Value *V = U;
            std::string FTyName;
            if (IsCompositeType(UTy) && !isa<PointerType>(UTy)){
                int offset = 0;
                for (auto oi = U->op_begin(), oe = U->op_end(); oi != oe; ++oi){
                    Value *ov = *oi;
                    GVChildParentMap[ov] = V;
                    GVChildParentOffsetMap[std::make_pair(ov, V)] = offset;
                    Type *OTy = ov->getType();
                    if (IsCompositeType(OTy) && !isa<PointerType>(OTy)){
                        User *ou = dyn_cast<User>(ov);
                        IniList.push_back(ou);
                    }
                    else if (Function *F = dyn_cast<Function>(ov)){
                        FTyName = SingleType2String(ov->getType());
                        GVTypeFunctionRecord(GV, F, ov, FTyName);

                    }
                    else if(GlobalVariable *GVinner = dyn_cast<GlobalVariable>(ov)){
                        IterativeGlobalVariable(GV, GVinner, ov);
                    }
                    else if(ConstantExpr *CE = dyn_cast<ConstantExpr>(ov)){
                        Instruction *Inst = CE->getAsInstruction();
                        Value *operand = Inst->getOperand(0);
                        if (GlobalVariable *GVinner = dyn_cast<GlobalVariable>(operand)){
                            IterativeGlobalVariable(GV, GVinner, ov);
                        }
                        else if(CastInst *CI = dyn_cast<CastInst>(Inst)){
                            Value *op = CI->getOperand(0);
                            Function *F = dyn_cast<Function>(ov->stripPointerCasts());
                            if(F!=nullptr){
                                Type *DestTy = CI->getDestTy();
                                Type *SrcTy = CI->getSrcTy();	
                                std::string SrcTyName = SingleType2String(SrcTy);
                                if (isClassType(SrcTyName)){
                                    std::string ClassTyName = GenClassTyName(SrcTyName);
                                    UpdateMLTypeFuncMap(ClassTyName, F);
                                }
                                else {
                                    FTyName = SingleType2String(DestTy);
                                    GVTypeFunctionRecord(GV, F, ov, FTyName);
                                }
                            }
                        }
                    }else{

                    }
                    offset++;
                }
            }

        }
    }
    else if (Function *Func = dyn_cast<Function>(Ini)) {
        Type *GTy = Ini->getType();
        std::string GTyName = SingleType2String(GTy);
        UpdateMLTypeFuncMap(GTyName, Func);
    }
    return;
}

//over
bool CallGraphPass::doInitialization(Module *M){
    errs() << "Collecting information..." << "\n";
#ifdef DTnoSH
	goto POS2;
#endif
    for (StructType* STy: M->getIdentifiedStructTypes()){
        if (STy->hasName() && !STy->isOpaque()){
            std::string STyID = GetStructIdentity(STy);
            std::string STyName = STy->getName().str();
            STyName = StructNameTrim(STyName);
            StructIDNameMap[STyID].insert(STyName);
        }
    }
POS2:
    for (Module::global_iterator gi = M->global_begin(); gi != M->global_end(); ++gi){
        GlobalVariable* GV = &*gi;		
        if (!GV->hasInitializer()) {
			continue;
		}	
        Constant *Ini = GV->getInitializer();
        GlobalVariableAnalysis(GV, Ini);
    }

	for (Module::global_iterator gi = M->global_begin(); gi != M->global_end(); ++gi) {		
		GlobalVariable* GV = &*gi;		
		if (!GV->hasInitializer()) {
			continue;
		}		
		Constant *Ini = GV->getInitializer();
		GlobalVariableAnalysis(GV, Ini);
	}

    for (Function &F : *M) {
#ifdef DTnoSH
		goto POS3;
#endif
		if (F.use_empty() && (F.getName().str() != "main")){
			continue;
		}
POS3:
		if (F.isDeclaration())
			continue;

		std::set<Value *> ArgSet;	
		for (Function::arg_iterator ai = F.arg_begin(), ae = F.arg_end(); ai != ae; ++ai) {
			Value *arg = ai;
			ArgSet.insert(arg);
		}

		if (F.hasAddressTaken()) {
			Ctx->AddressTakenFuncs.insert(&F);
		}

		for (inst_iterator i = inst_begin(F), e = inst_end(F); i != e; ++i){
			Instruction *I = &*i;
			printInstruction(I);
#ifdef DTnoSH
			goto POS1;
#endif

			if (IsCompoundInst(I)) {
				InstHierarchy.clear();
				UnfoldCompoundInst(I);
			}

			if (isa<MemCpyInst>(I)) {
				MemCpyInstAnalysis(I);
			}
			else if (StoreInst *SI = dyn_cast<StoreInst>(I)){
				StoreInstAnalysis(SI);
				Value *PO = SI->getPointerOperand();
				Value *VO = SI->getValueOperand();
				if (ArgSet.find(VO) != ArgSet.end() && isa<AllocaInst>(PO)){
					AllocaInst *AI = dyn_cast<AllocaInst>(PO);
					ArgAllocaSet.insert(AI);	
				}
			}

			else if (SelectInst *SeI = dyn_cast<SelectInst>(I)) {
				SelectInstAnalysis(SeI);
			}

			else if (CastInst *CastI = dyn_cast<CastInst>(I)){
				CastInstAnalysis(CastI);
			}
			
			else if (GetElementPtrInst *GEPI = dyn_cast<GetElementPtrInst>(I)) {
				GEPInstAnalysis(GEPI);
			}
			else if(CallInst *CallI = dyn_cast<CallInst>(I)){
				CallInstAnalysis(CallI);
			}

		}
		
		if (F.hasExternalLinkage()) {
			Ctx->GlobalFuncMap[F.getGUID()] = &F;
		}

    }
    return false;
}

//over
void CallGraphPass::CallInstAnalysis(CallInst *CallI){
	Value *V = CallI->getCalledOperand();
	std::string FTyName;
	std::string MLTypeName;
	Type *FTy;
	if (ConstantExpr *CE = dyn_cast<ConstantExpr>(V)){
		Instruction *Inst = CE->getAsInstruction();
		if (CastInst *CastI = dyn_cast<CastInst>(Inst)){
			Function *F = dyn_cast<Function>(V->stripPointerCasts());
			if (F != NULL) {
				FunctionCastAnalysis(F, CastI);
			}
		}
	}

	for (auto ai = CallI->arg_begin(), ae = CallI->arg_end(); ai != ae; ++ai){
		Value *arg = *ai;
		Type *argType = arg->getType();
		MLTypeName = SingleType2String(argType);
		MLTypeName = GenerateMLTypeName(arg, MLTypeName);

		if (Function *Func = dyn_cast<Function>(arg)){
			FTyName = SingleType2String(Func->getType());
			if (FTyName != MLTypeName) {
				UpdateMLTypeFuncMap(MLTypeName, Func);
			}
			else {
				MLTypeName = FTyName + "|&"; // conservative
				UpdateMLTypeFuncMap(MLTypeName, Func);
			}
		}

	}


	if (DbgValueInst *dbgvI = dyn_cast<DbgValueInst>(CallI)) {	
		Value *v = dbgvI->getValue();
		if (v) {
			if (Function *dbgF = dyn_cast<Function>(v)) {
				FTyName = SingleType2String(dbgF->getType());
				FTyName += "|&";
				UpdateMLTypeFuncMap(FTyName, dbgF);
			}
		}
	}

}

//over
std::string CallGraphPass::FunctionCastAnalysis(Function *F, CastInst *CastI) {
	Type *SrcTy = CastI->getSrcTy();
	Type *DestTy = CastI->getDestTy();
	std::string STypeName = SingleType2String(SrcTy);
	std::string DTypeName = SingleType2String(DestTy);
	
	// Update maps
	UpdateMLTypeFuncMap(STypeName, F);	
	UpdateMLTypeFuncMap(DTypeName, F);	
	UpdateRelationshipMap(STypeName, DTypeName);
	UpdateRelationshipMap(DTypeName, STypeName);
	
	return DTypeName;
}

//over
void CallGraphPass::SelectInstAnalysis(SelectInst *SI) {		
	Value *TV = SI->getTrueValue();
	Value *FV = SI->getFalseValue();

	// Conservatively record functions in T/F branches as targets
	if (Function *F = dyn_cast<Function>(TV)) {
		Type *FTy = F->getType();
		std::string FTyName = SingleType2String(FTy);
		FTyName += "|&";
		UpdateMLTypeFuncMap(FTyName, F);
	}
	if (Function *F = dyn_cast<Function>(FV)) {			
		Type *FTy = F->getType();
		std::string FTyName = SingleType2String(FTy);
		FTyName += "|&";
		UpdateMLTypeFuncMap(FTyName, F);
	}
	return;	
}

//over
void CallGraphPass::StoreInstAnalysis(StoreInst *SI){
	Value *VO = SI->getValueOperand();
	Value *PO = SI->getPointerOperand();
	Type *VTy = VO->getType();
	Type *PTy = PO->getType();
	std::string VTypeName;
	std::string PTypeName;
	Instruction *EI;

	if (PointerType *PPTy = dyn_cast<PointerType>(PTy)){
		PTy = PPTy->getPointerElementType();
	}

	if (IsGeneralPointer(PTy) || isa<IntegerType>(PTy)) {
		UnsupportedSet.insert(typeHash(PTy));
	}
	if (IsGeneralPointer(VTy) || isa<IntegerType>(VTy)) {
		UnsupportedSet.insert(typeHash(VTy));
	}
	EI = InstHierarchy[SI][1];

	if (EI) {
		if (CastInst *ECI = dyn_cast<CastInst>(EI)) {
			PTypeName = CastInstAnalysis(ECI);
		}
		else if (GetElementPtrInst *EGEPI = dyn_cast<GetElementPtrInst>(EI)) {
			PTypeName = GEPInstAnalysis(EGEPI);
		}
	}
	else {	
		PTypeName = SingleType2String(PTy);
		PTypeName = GenerateMLTypeName(PO, PTypeName);		
	}

	EI = InstHierarchy[SI][0];
	if(EI){
		if (CastInst *ECI = dyn_cast<CastInst>(EI)) {
			VTypeName = CastInstAnalysis(ECI);
		}
		else if (GetElementPtrInst *EGEPI = dyn_cast<GetElementPtrInst>(EI)) {
			VTypeName = GEPInstAnalysis(EGEPI);
		}
		UpdateRelationshipMap(PTypeName, VTypeName);
	}else{
		if (Function *F = dyn_cast<Function>(VO)) {	    	
			if (PTypeName.length() != 0) {
				UpdateMLTypeFuncMap(PTypeName, F);
			} 			
		}
		else if (isa<PointerType>(VTy)){
			VTypeName = SingleType2String(VTy);
			VTypeName = GenerateMLTypeName(VO, VTypeName);
			if (VTypeName != PTypeName) {
				UpdateRelationshipMap(PTypeName, VTypeName);
			}
		}
		else if(SelectInst *SeI = dyn_cast<SelectInst>(VO)){
			Value *TV = SeI->getTrueValue();
			Value *FV = SeI->getFalseValue();

			if (Function *F = dyn_cast<Function>(TV)) {
				if (PTypeName.length() != 0) {
					UpdateMLTypeFuncMap(PTypeName, F);
					//ReferMap[stringHash(PTypeName)] = PTypeName;
				}
			}
			if (Function *F = dyn_cast<Function>(FV)) {			
				if (PTypeName.length() != 0) {
					UpdateMLTypeFuncMap(PTypeName, F);
					//ReferMap[stringHash(PTypeName)] = PTypeName;
				}
			}
		}
		else if(CastInst *CastI = dyn_cast<CastInst>(VO)){
			Type *CastSrc = CastI->getSrcTy();
			VTypeName = SingleType2String(CastSrc);
			VTypeName = GenerateMLTypeName(CastI->getOperand(0), VTypeName);
			if (VTypeName != PTypeName) {
				UpdateRelationshipMap(PTypeName, VTypeName);
			}	
		}
		else if(CallInst *CaI = dyn_cast<CallInst>(VO)){
			Function *CalledFunc = CaI->getCalledFunction(); //这里不是和返回值相关吗？
			if (CalledFunc) {		
				if (PTypeName.length() != 0) {
					UpdateMLTypeFuncMap(PTypeName, CalledFunc);
					//ReferMap[stringHash(PTypeName)] = PTypeName;
				}
			}
		}
		else if(GlobalVariable *GV = dyn_cast<GlobalVariable>(VO)){
			VTypeName = SingleType2String(VTy);
			UpdateRelationshipMap(PTypeName, VTypeName);
		}
	}
}

//over
std::string CallGraphPass::CastInstAnalysis(CastInst *CI){
	std::string STypeName;
	std::string DTypeName;
	Type *SrcTy = CI->getSrcTy();
	Type *DestTy = CI->getDestTy();

	if (IsGeneralPointer(SrcTy) || isa<IntegerType>(SrcTy)) {
		UnsupportedSet.insert(typeHash(SrcTy));
	}
	if (IsGeneralPointer(DestTy) || isa<IntegerType>(DestTy)) {
		UnsupportedSet.insert(typeHash(DestTy));
	}

	if (IsUnsupportedType(SrcTy) && IsCompositeType(DestTy)){
		EscapingSet.insert(SingleType2String(DestTy));
	}

	if (IsUnsupportedType(DestTy) && IsCompositeType(SrcTy)) {
		EscapingSet.insert(SingleType2String(SrcTy));
	}

	if (Instruction *EI = InstHierarchy[CI][0]){
		if (GetElementPtrInst *EGEPI = dyn_cast<GetElementPtrInst>(EI)) {
			STypeName = GEPInstAnalysis(EGEPI);
		}
	}
	else{
		STypeName = SingleType2String(SrcTy);
		STypeName = GenerateMLTypeName(CI->getOperand(0), STypeName);
	}

	if (Instruction *EI = InstHierarchy[CI][1]) {
		if (GetElementPtrInst *EGEPI = dyn_cast<GetElementPtrInst>(EI)) {
			DTypeName = GEPInstAnalysis(EGEPI);
		}
	}else{
		DTypeName = SingleType2String(DestTy);
		unsigned operandNum = CI->getNumOperands();
		if (operandNum > 1){
			DTypeName = GenerateMLTypeName(CI->getOperand(1), DTypeName);
		}
	}

	if (DTypeName.length() == 0 && STypeName.length() !=0) {
		UpdateRelationshipMap(DTypeName, STypeName);
	}
	else if (STypeName.length() == 0 && DTypeName.length() !=0) {
		UpdateRelationshipMap(STypeName, DTypeName);
	}
	else if (STypeName.length() == 0 && DTypeName.length() ==0) {
		// Do NOT record in the map
	}
	else {
		UpdateRelationshipMap(STypeName, DTypeName);
		UpdateRelationshipMap(DTypeName, STypeName);
	}
	return DTypeName;
}

//over
bool CallGraphPass::IsUnsupportedType(Type *Ty) {
	if (UnsupportedSet.find(typeHash(Ty)) != UnsupportedSet.end())
		return true;
	else
		return false;
}

//over
void CallGraphPass::MemCpyInstAnalysis(Instruction *I){
	if (MemCpyInst *MCI = dyn_cast<MemCpyInst>(I)) {
		std::string DTypeName;
		std::string STypeName;
		Value *dest = MCI->getRawDest();
		Value *src = MCI->getRawSource();
		CastInst *destCI;
		CastInst *srcCI;

		if (isa<CastInst>(dest)) {
			destCI = dyn_cast<CastInst>(dest);
		}
		else if (ConstantExpr *destCE = dyn_cast<ConstantExpr>(dest)){
			Instruction *destInst = destCE->getAsInstruction();
			if (isa<CastInst>(destInst)){
				destCI = dyn_cast<CastInst>(destInst);
			}
		}else{
			return;
		}

		if (isa<CastInst>(src)) {
			srcCI = dyn_cast<CastInst>(src);
		}
		else if (ConstantExpr *srcCE = dyn_cast<ConstantExpr>(src)) {
			Instruction *srcInst = srcCE->getAsInstruction();
			if (isa<CastInst>(srcInst)) {
				srcCI = dyn_cast<CastInst>(srcInst);
			}
		}
		else {return;}

		Type *destTy = destCI->getSrcTy();
		Type *srcTy = srcCI->getSrcTy();
		if (isa<PointerType>(srcTy) && isa<PointerType>(destTy)
			&& !IsGeneralPointer(srcTy) && !IsGeneralPointer(destTy))
		{
			DTypeName = SingleType2String(destTy);
			STypeName = SingleType2String(srcTy);

			DTypeName = GenerateMLTypeName(destCI->getOperand(0), DTypeName);
			STypeName = GenerateMLTypeName(srcCI->getOperand(0), STypeName);

			UpdateRelationshipMap(DTypeName, STypeName);
		}
	}
}

//over
void CallGraphPass::UpdateRelationshipMap(std::string CType, std::string FType){
	if (!IsUnsupportedTypeStr(CType) && !IsUnsupportedTypeStr(FType)){
		if (IsCompositeTypeStr(CType) && IsCompositeTypeStr(FType)){
			TypeRelationshipMap[CType].insert(FType);
		}
		if (!IsCompositeTypeStr(CType) && !IsCompositeTypeStr(FType)) {
			TypeRelationshipMap[CType].insert(FType);
		}
	}
}

//over
bool CallGraphPass::IsCompositeTypeStr(std::string TyStr) {
	if (TyStr.substr(0,6) == "struct" || 
		TyStr.substr(0,5) == "array" || 
		TyStr.substr(0,6) == "vector" ||
		TyStr.substr(0,5) == "union") {
		return true;		
	}
	else {
		return false;
	}
}

//over
bool CallGraphPass::IsUnsupportedTypeStr(std::string TyStr){
	if (TyStr.substr(0,1) == "i" && !HasSubString(TyStr, "(") && !HasSubString(TyStr, ")")){
		std::string s = TyStr.substr(1, (TyStr.length()-1));
		while (s.substr((s.length()-1), 1) == "*") {
			s = s.substr(0, (s.length()-1));
		}
		for (char const &c : s) {
        	if (std::isdigit(c) == 0) {
        		return false;
        	}
    	}
		return true;
	}else{
		return false;
	}
}

//over
bool CallGraphPass::HasSubString(std::string str, std::string substr) {
	std::string::size_type idx;
	idx = str.find(substr);
	if (idx == std::string::npos) {
		return false;
	}
	else {
		return true;
	}
}

//over
std::string CallGraphPass::GenerateMLTypeName(Value *VO, std::string MLTypeName) {
	VO = NextLayerTypeExtraction(VO);//src
	while (VO != NULL) {
		if (ConstantExpr *CE = dyn_cast<ConstantExpr>(VO)){
			Instruction *Inst = CE->getAsInstruction();
			if (GetElementPtrInst *GEPInst = dyn_cast<GetElementPtrInst>(Inst)){
				MLTypeName = GEPInstAnalysis(GEPInst);
			}
			break;
		}
		if (TyName != ""){
			MLTypeName += "|" + TyName;
			TyName = "";
		}
		VO = NextLayerTypeExtraction(VO);
	}
	return MLTypeName;
}

//over
std::string CallGraphPass::GEPInstAnalysis(GetElementPtrInst *GEPI){
	std::string MLTypeName;
	std::string EqualTypeName;  
	std::string LayerTyName;
	list<std::string> TyNameList;
	list<std::string> TyNameList_backup;
	Type *LayerTy = NULL;

	unsigned opNum = GEPI->getNumOperands();
	bool equal = false;
	uint64_t Idx;
	int offset = 0;
	int offsetNum;
	Type *SrcTy = GEPI->getSourceElementType();	
	for (auto oi = GEPI->idx_begin(), oe = GEPI->idx_end(); oi != oe; ++oi){
		offset++;
		SmallVector<Value *, 8> Ops(GEPI->idx_begin(), GEPI->idx_begin() + offset);
		LayerTy = GetElementPtrInst::getIndexedType(SrcTy, Ops);
		LayerTyName = SingleType2String(LayerTy);

		if (offset > 1 && GEPI->getOperand(offset) == 0) {
			equal = true;
    	}

		if (offset < (opNum-1)){
			if (ConstantInt* CInt = dyn_cast<ConstantInt>(GEPI->getOperand(offset+1))){
				offsetNum = CInt->getSExtValue();
				LayerTyName += "#" + std::to_string(offsetNum);
			}else{
				LayerTyName += "#?";
			}
		}
		TyNameList.push_back(LayerTyName);
	}
	TyNameList_backup = TyNameList;

	if (!TyNameList.empty()){
		MLTypeName = TyNameList.back();
		TyNameList.pop_back();
		while (!TyNameList.empty()){
			MLTypeName += "|" + TyNameList.back();
			TyNameList.pop_back();			
		}
	}else{
		MLTypeName = SingleType2String(SrcTy);
	}

	if(equal==true){
		TyNameList_backup.pop_back();
		if (!TyNameList_backup.empty()){
			EqualTypeName = TyNameList_backup.back();
			TyNameList_backup.pop_back();
			while (!TyNameList_backup.empty()) {
				EqualTypeName += "|" + TyNameList_backup.back();
				TyNameList_backup.pop_back();
			}

			if (MLTypeName != EqualTypeName) {
				UpdateRelationshipMap(MLTypeName, EqualTypeName);
				UpdateRelationshipMap(EqualTypeName, MLTypeName);
			}
		}
	}
	return MLTypeName;
}

//over
Value *CallGraphPass::NextLayerTypeExtraction(Value *v){
	if (GetElementPtrInst *GEP = dyn_cast<GetElementPtrInst>(v)){
		if (GEP->getNumIndices() == 1){
			TyName = "";
			return GEP->getPointerOperand();

		}
		Type *Ty = GEP->getPointerOperandType();
		if (IsCompositeType(Ty)) {
			unsigned opNum = GEP->getNumOperands();
			if (ConstantInt* CInt = dyn_cast<ConstantInt>(GEP->getOperand(opNum-1))){
				int offsetNum = CInt->getSExtValue();
				std::string offsetstr = std::to_string(offsetNum);
				TyName = SingleType2String(Ty) + "#" + offsetstr;
			}else{
				TyName = SingleType2String(Ty) + "#?";
			}
			return GEP->getPointerOperand();
		}
		else{
			TyName = "";
			return NULL;
		}
	}
	else if(LoadInst *LI = dyn_cast<LoadInst>(v)){
		TyName = "";
		return NextLayerTypeExtraction(LI->getOperand(0));
	}
	else if (ConstantExpr *CE = dyn_cast<ConstantExpr>(v)){
		TyName = "";
		return CE;
	}
	else if (AllocaInst *AI = dyn_cast<AllocaInst>(v)){
		TyName = "";
		AIFlag = true;
		RecordAI = AI;
		return NULL;
	}
	else if (CastInst *CI = dyn_cast<CastInst>(v)){
		Type *SrcTy = CI->getSrcTy();
		std::string STyName = SingleType2String(SrcTy);
#ifdef DTnoSH
		TyName = "";
		return NULL;
#endif
		if (STyName.length() == 0){
			TyName = "";
			return NextLayerTypeExtraction(CI->getOperand(0));
		}
		else{
			TyName = "";
			return NULL;
		}
	}
	else{
		TyName = "";
		return NULL;
	}
	return v;
}

//over
bool CallGraphPass::IsGeneralPointer(Type *Ty) {
	while (PointerType *PTy = dyn_cast<PointerType>(Ty)) {
		Ty = PTy->getPointerElementType();
	}
	return Ty->isIntegerTy();
}

//over
void CallGraphPass::UnfoldCompoundInst(Instruction *I){
	unsigned operandNum = I->getNumOperands();
	for (unsigned index = 0; index < operandNum; index++){
		Value *operand = I->getOperand(index);
		if (operand->getType()->isPointerTy() && isa<ConstantExpr>(operand)){
			ConstantExpr *CE = dyn_cast<ConstantExpr>(operand);
			Instruction * newInst = CE->getAsInstruction();
			InstHierarchy[I][index] = newInst;
			UnfoldCompoundInst(newInst);
		}
	}
}

//over
bool CallGraphPass::IsCompoundInst(Instruction *I) {
	unsigned operandNum = I->getNumOperands();
	for (unsigned index = 0; index < operandNum; index++){
		Value *operand = I->getOperand(index);
		if (operand->getType()->isPointerTy() && isa<ConstantExpr>(operand)) {
			return true;
		}
	}
	return false;
}


bool CallGraphPass::runOnModule(Module *M){
	errs() << "Identify indirect call targets with SMLTA..." << "\n";
	for (Module::iterator f = M->begin(), fe = M->end(); f != fe; ++f){

		Function *F = &*f;
		DerivedClassMap.clear();	
		for (inst_iterator i = inst_begin(F), e = inst_end(F); i != e; ++i){
			printInstruction(&*i);
			if (StoreInst *SI = dyn_cast<StoreInst>(&*i)){
				Value *VO = SI->getValueOperand();
				Value *PO = SI->getPointerOperand();
				if (CastInst *CastI = dyn_cast<CastInst>(VO)){
					Type *SrcTy = CastI->getSrcTy();
					std::string SrcTyName = SingleType2String(SrcTy);
					if (SrcTyName.substr(0,6) == "class.") {
						SrcTyName = StripClassType(SrcTyName);
						DerivedClassMap[PO] = SrcTyName;
					}
				}
			}

			if (CallInst *CI = dyn_cast<CallInst>(&*i)){
				Ctx->CallSet.insert(CI);
				FuncSet *FS = &Ctx->Callees[CI];

				Value *CV = CI->getCalledOperand();
				CV = CV->stripPointerCasts();
				Function *CF = dyn_cast<Function>(CV);

				if (!CF){
					FindCalleesWithSMLTA(CI, *FS);
					for (auto F : *FS) {
						Ctx->Callers[F].insert(CI);
					}
					Ctx->IndirectCallInsts.push_back(CI);
				}
				else{
					if (CF->isDeclaration()){
						if (Function *GF = Ctx->GlobalFuncMap[CF->getGUID()]) {
							CF = GF;
						}
						FS->insert(CF);
						Ctx->Callers[CF].insert(CI);
					}
				}
			}
		}
	}
    return false;
}

//over
bool CallGraphPass::FindCalleesWithSMLTA(CallInst *CI, FuncSet &FS){
	std::string MLTypeName;
	Value *CV = CI->getCalledOperand();
	Type *LayerTy = CV->getType();
	MLTypeName = SingleType2String(LayerTy);

	if (isClassType(MLTypeName)){
		MLTypeName = GenClassTyName(MLTypeName);
		auto ai = CI->arg_begin();
		Value *arg0 = *ai;

		if (LoadInst *LI = dyn_cast<LoadInst>(arg0)){
			Value *LIop = LI->getOperand(0);
			if (DerivedClassMap.find(LIop) != DerivedClassMap.end()){
				std::string classTyName = DerivedClassMap[LIop];
				int index = MLTypeName.find("|");
				MLTypeName = MLTypeName.substr(0, index+1) + classTyName;
			}
		}
		FS = MLTypeFuncMap[stringHash(MLTypeName)]; 
	}
	else{
		MLTypeName = GenerateMLTypeName(CV, MLTypeName);
		if (AIFlag == true) {
			AIFlag = false; // turn off AIFlag
			if (ArgAllocaSet.find(RecordAI) != ArgAllocaSet.end()) {
				MLTypeName += "|&";
			}
		}
	}

	if (TargetLookupMap.find(stringHash(MLTypeName)) != TargetLookupMap.end()) {
		FS = TargetLookupMap[stringHash(MLTypeName)];
	}else{
		FS = MLTypeFuncMap[stringHash(MLTypeName)];
		ExhaustiveSearch4FriendTypes(MLTypeName);

		StrSet FTySet;
		StrSet FriendTySetRound1;
		StrSet FriendTySetRound2;
		StrSet FriendTySetRound3;

		FTySet = FriendTyMap[MLTypeName];

		StrSet MatchedTySet;	// Types match with CheckType
		StrSet AllMatchedTySet;	// Types match with all elements in FTySet	
		StrSet CumuTySet;

		for (std::set<std::string>::iterator TSit = FTySet.begin(); TSit != FTySet.end(); TSit++){
			std::string CheckType = *TSit;
			list<std::string> CheckTyList=MLTypeName2List(CheckType);
			MatchedTySet.clear();
			CumuTySet.clear();

			std::string FirstLayer = CheckTyList.front();
			CheckTyList.pop_front();
			CumuTySet.insert(FirstLayer);

			MatchedTySet = MatchedTyMap[stringHash(CheckType)];

			if (!MatchedTySet.empty()) {
				AllMatchedTySet.insert(MatchedTySet.begin(), MatchedTySet.end());
				continue;
			}
			// NOCACHE
			if (CheckTyList.empty()) {	// Single-layer type
				//errs() << "single-layer " << "\n";
				//只有函数签名的那一层
				MatchedTySet = AddFuzzyTypeAndCopySet(CumuTySet);
				AllMatchedTySet.insert(MatchedTySet.begin(), MatchedTySet.end());
			}
			else {	// >= 2 layers
				std::string SecondLayer = CheckTyList.front();
				if (SecondLayer == "&") {
					MatchedTySet = CoverAll(CumuTySet, 1);
					AllMatchedTySet.insert(MatchedTySet.begin(), MatchedTySet.end());
					MatchedTyMap[stringHash(CheckType)] = MatchedTySet;
					continue;
				}
				CheckTyList.pop_front();				
				CumuTySet = UpdateCumuTySet(CumuTySet, 1, SecondLayer);
				
				if (CheckTyList.empty()) {	// Two-layer type
					MatchedTySet = AddFuzzyTypeAndCopySet(CumuTySet);
					AllMatchedTySet.insert(MatchedTySet.begin(), MatchedTySet.end());
				}
				else { // >= 3 layers
					std::string ThirdLayer = CheckTyList.front();
					if (ThirdLayer == "&") {
						MatchedTySet = CoverAll(CumuTySet, 2);
						AllMatchedTySet.insert(MatchedTySet.begin(), MatchedTySet.end());
						MatchedTyMap[stringHash(CheckType)] = MatchedTySet;
						continue;
					}
					CheckTyList.pop_front();
					CumuTySet = UpdateCumuTySet(CumuTySet, 2, ThirdLayer);
					
					if (CheckTyList.empty()) {	// Three-layer type
						MatchedTySet = AddFuzzyTypeAndCopySet(CumuTySet);
						AllMatchedTySet.insert(MatchedTySet.begin(), MatchedTySet.end());
					}
					else {	// >= 4 layers
						std::string FourthLayer = CheckTyList.front();
						if (FourthLayer == "&") {
							MatchedTySet = CoverAll(CumuTySet, 3);
							AllMatchedTySet.insert(MatchedTySet.begin(), MatchedTySet.end());
							MatchedTyMap[stringHash(CheckType)] = MatchedTySet;
							continue;
						}
						CheckTyList.pop_front();
						CumuTySet = UpdateCumuTySet(CumuTySet, 3, FourthLayer);
						
						if (CheckTyList.empty()) {	// Four-layer type
							MatchedTySet = AddFuzzyTypeAndCopySet(CumuTySet);
							AllMatchedTySet.insert(MatchedTySet.begin(), MatchedTySet.end());
						}
						else {	// >= 5 layers
							std::string FifthLayer = CheckTyList.front();
							if (FifthLayer == "&") {
								MatchedTySet = CoverAll(CumuTySet, 4);
								AllMatchedTySet.insert(MatchedTySet.begin(), MatchedTySet.end());
								MatchedTyMap[stringHash(CheckType)] = MatchedTySet;
								continue;
							}
							CheckTyList.pop_front();
							CumuTySet = UpdateCumuTySet(CumuTySet, 4, FifthLayer);
							
							if (CheckTyList.empty()) {	// Five-layer type
								MatchedTySet = AddFuzzyTypeAndCopySet(CumuTySet);
								AllMatchedTySet.insert(MatchedTySet.begin(), MatchedTySet.end());
							}
							else {	// >= 6 layers
								std::string SixthLayer = CheckTyList.front();
								if (SixthLayer == "&") {
									MatchedTySet = CoverAll(CumuTySet, 5);
									AllMatchedTySet.insert(MatchedTySet.begin(), MatchedTySet.end());
									MatchedTyMap[stringHash(CheckType)] = MatchedTySet;
									continue;
								}						
								CheckTyList.pop_front();
								CumuTySet = UpdateCumuTySet(CumuTySet, 5, SixthLayer);
								
								if (CheckTyList.empty()) {	// Six-layer type
									MatchedTySet = AddFuzzyTypeAndCopySet(CumuTySet);
									AllMatchedTySet.insert(MatchedTySet.begin(), MatchedTySet.end());
								}
								else {	// >= 7 layers
									std::string SeventhLayer = CheckTyList.front();
									if (SeventhLayer == "&") {
										MatchedTySet = CoverAll(CumuTySet, 6);
										AllMatchedTySet.insert(MatchedTySet.begin(), MatchedTySet.end());
										MatchedTyMap[stringHash(CheckType)] = MatchedTySet;
										continue;
									}	
									CheckTyList.pop_front();
									CumuTySet = UpdateCumuTySet(CumuTySet, 6, SeventhLayer);
									
									if (CheckTyList.empty()) {	// Seven-layer type
										MatchedTySet = AddFuzzyTypeAndCopySet(CumuTySet);
										AllMatchedTySet.insert(MatchedTySet.begin(), MatchedTySet.end());
									}
									else {	// > 7 layers, not in scope
										std::string OuterLayer = "&";
										CheckTyList.pop_front();
										CumuTySet = UpdateCumuTySet(CumuTySet, 7, OuterLayer);
										MatchedTySet = AddFuzzyTypeAndCopySet(CumuTySet);
										AllMatchedTySet.insert(MatchedTySet.begin(), MatchedTySet.end());
									}
								}
							}
						}
					}
				}
			}
			
			MatchedTyMap[stringHash(CheckType)] = MatchedTySet;
		}

		FuncSet FStmp;
		for (std::string t: AllMatchedTySet){
			FStmp = MLTypeFuncMap[stringHash(t)];
			FS = FSMerge(FS, FStmp);
			FStmp.clear();
		}

		FuncSet ATFS;
		for (auto F: FS) {
			if (F->hasAddressTaken()) {
				ATFS.insert(F);
			}
		}
		FS = ATFS;
		TargetLookupMap[stringHash(MLTypeName)] = FS;
	}

	Ctx->NumIndirectCallTargets += FS.size();

	if (FS.size() == 0) {
		Ctx->NoTargetCalls++;
	}
	else if (FS.size() >= 1 && FS.size() < 2 ) {
		Ctx->ZerotTargetCalls++;
	}
	else if (FS.size() >= 2 && FS.size() < 4 ) {
		Ctx->OnetTargetCalls++;
	}
	else if (FS.size() >= 4 && FS.size() < 8 ) {
		Ctx->TwotTargetCalls++;
	}
	else if (FS.size() >= 8 && FS.size() < 16 ) {
		Ctx->ThreetTargetCalls++;
	}
	else if (FS.size() >= 16 && FS.size() < 32 ) {
		Ctx->FourtTargetCalls++;
	}
	else if (FS.size() >= 32 && FS.size() < 64 ) {
		Ctx->FivetTargetCalls++;
	}
	else if (FS.size() >= 64 && FS.size() < 128 ) {
		Ctx->SixtTargetCalls++;
	}
	else if (FS.size() >= 128 && FS.size() < 256 ) {
		Ctx->SeventTargetCalls++;
	}
	else if (FS.size() >= 256 ) {
		Ctx->EighttTargetCalls++;
	}
	return true;
}

//over
FuncSet CallGraphPass::FSMerge(FuncSet FS1, FuncSet FS2) {
	for (auto F: FS2) {
		FS1.insert(F);
	}
	return FS1;
}

//over
StrSet CallGraphPass::CoverAll(StrSet CumuTySet, int map) {
	StrSet MatchedTySet;
	StrSet LayerTySet;
	StrSet NewCumuTySet;
	std::string CumuType;

	while (map <= 7){
		for (std::string t: CumuTySet){
			LayerTySet = LookupTypeRecordMap(t, map);
			for (std::string l: LayerTySet) {
				CumuType = t + "|" + l;
				NewCumuTySet.insert(CumuType);
				MatchedTySet.insert(CumuType);
			}
		}
		if (NewCumuTySet.empty()) {
			break;
		}
		CumuTySet = NewCumuTySet;
		NewCumuTySet.clear();
		map++;
	}
	return MatchedTySet;
}

//over
StrSet CallGraphPass::AddFuzzyTypeAndCopySet(StrSet CumuSet){
	StrSet MatchedSet;
	std::string FuzzyType;
	for (std::string t: CumuSet){
		if (t.substr(t.length()-1,1) == "&") {
			MatchedSet.insert(t);
		}else{
			FuzzyType = t + "|&";
			MatchedSet.insert(t);
			MatchedSet.insert(FuzzyType);
		}
	}
	return MatchedSet;
}

//over
StrSet CallGraphPass::UpdateCumuTySet(StrSet CumuTySet, int map, std::string LayerType){
	StrSet NewSet;
	StrSet LayerTySet;
	std::string CumuType;
	for (std::string t: CumuTySet){
		if (t.substr(t.length()-1,1) == "&") {
			NewSet.insert(t);
		}
		LayerTySet = LookupTypeRecordMap(t, map);
		for (std::string e: LayerTySet){
			
			if (LayerMatch(e, LayerType)){
				CumuType = t + "|" + e;
				NewSet.insert(CumuType);
			}
		}

	}
	return NewSet;
}

//over
bool CallGraphPass::LayerMatch(std::string s1, std::string s2){
	if (s1 == s2) {
		return true;
	}
	else if (s1.substr(0,1) == "&" || s2.substr(0,1) == "&") {
		return true;
	}
	else if(s1.substr(0,11) == "struct.anon"){
		if (s2.substr(0,6) != "struct"){
			return false;
		}
		int pos1 = s1.find_last_of("#");
		int pos2 = s2.find_last_of("#");

		std::string s1Index = s1.substr(pos1);
		std::string s2Index = s2.substr(pos2);
		if (s1Index == s2Index) {	// index is the same
			return true;	
		}
		else {return false;}
	}
	else if (s2.substr(0,11) == "struct.anon"){
		if (s1.substr(0,6) != "struct") {return false;}
		int pos1 = s1.find_last_of("#");
		int pos2 = s2.find_last_of("#");
		std::string s1Index = s1.substr(pos1);
		std::string s2Index = s2.substr(pos2);
		if (s1Index == s2Index) {	// index is the same
			return true;	
		}
		else {return false;}
	}
	else if(s1.substr(s1.length()-1,1) == "?" || s2.substr(s2.length()-1,1) == "?"){
		int pos1 = s1.find_last_of("#");
		int pos2 = s2.find_last_of("#");
		std::string s1Name = s1.substr(0,pos1);
		std::string s2Name = s2.substr(0,pos2);
		if (s1Name == s2Name) {
			return true;
		}
		else {return false;}
	}else{
		return false;
	}
}

//over
StrSet CallGraphPass::LookupTypeRecordMap(std::string t, int map) {
	StrSet Stmp;

	if (map == 1) {
		Stmp = FirstMap[t];
	}
	else if (map == 2) {
		Stmp = SecondMap[t];
	}
	else if (map == 3) {
		Stmp = ThirdMap[t];
	}
	else if (map == 4) {
		Stmp = FourthMap[t];
	}
	else if (map == 5) {
		Stmp = FifthMap[t];
	}
	else if (map == 6) {
		Stmp = SixthMap[t];
	}
	else if (map == 7) {
		Stmp = SeventhMap[t];
	}
	
	return Stmp;
}

//over
void CallGraphPass::ExhaustiveSearch4FriendTypes(std::string Search4Type){
	list<std::string> MLTyList;
	MLTyList = MLTypeName2List(Search4Type);

	LayerNumSet.insert(MLTyList.size());
	LayerNumArray[MLTyList.size()-1]++;
	int LayerNum = MLTyList.size();

	std::string MLTyArray[LayerNum];
	
	for (int layer = 0; layer < LayerNum; layer++) {
		MLTyArray[layer] = MLTyList.front();
		MLTyList.pop_front();
	}

	int ArraySize = (1 + LayerNum) * LayerNum / 2;

	std::string SplitArray[ArraySize][3];
	std::string head, body, tail;

	int i = 0;

	for (int LayerSpan = 0; LayerSpan < LayerNum; LayerSpan++){
		for (int BodyIdx = 0; BodyIdx < LayerNum-LayerSpan; BodyIdx++){
			head = "";
			body = "";
			tail = "";

			if (BodyIdx != 0) {
				for (int j = 0; j < BodyIdx; j++) {
					head += MLTyArray[j] + "|";
				}
			}
			SplitArray[i][0] = head;
			int BodyEnd = BodyIdx + LayerSpan;

			for (int k = BodyIdx; k <= BodyEnd; k++) {
				body += MLTyArray[k] + "|";
			}	
			body.pop_back();		
			SplitArray[i][1] = body;

			int TailIdx = BodyIdx+LayerSpan+1;

			if (TailIdx < LayerNum) {
				for (int l = TailIdx; l < LayerNum; l++) {
					tail += "|" + MLTyArray[l];
				}
			}
			SplitArray[i][2] = tail;
			 
			i++;
		}
	}

	StrSet TS; // Search4Type's friend type set
	StrSet bodyTS;
	StrSet SFSet; // Sub-type's friend type set		
	std::string FriendType;
	bool first;	
	for (int Aidx = 0; Aidx < ArraySize; Aidx++) {
		head = SplitArray[Aidx][0];
		body = SplitArray[Aidx][1]; // Look for body's friend types
		tail = SplitArray[Aidx][2];
		bodyTS.clear();
		list<std::string> bodyList;
		bodyList = MLTypeName2List(body);
		std::string bodyFst = bodyList.front();
		std::string bodyIdx;
		std::string bodyRaw;

		if ((i = bodyFst.find("#")) != string::npos){
			bodyIdx = bodyFst.substr(i);
			bodyRaw = body;
			bodyRaw.erase(i, bodyIdx.length());
		}
		else{
			bodyIdx = "";
			bodyRaw = body;
		}

		if (NewTypeRelationshipMap.find(bodyRaw) != NewTypeRelationshipMap.end()){
			SFSet = NewTypeRelationshipMap[bodyRaw];
		}
		else{
			if (Aidx == 0) {
				first = true;
			}
			else {
				first = false;
			}
			SFSet = UpgradeTypeRelationshipMap(bodyRaw, first);
		}
		
		if (SFSet.empty()){
			FriendType = head + body + tail;
			bodyTS.insert(FriendType);
		}
		else{
			for (StrSet::iterator SFit = SFSet.begin(); SFit != SFSet.end(); SFit++){
				if (*SFit == "&") {
					FriendType = head + "&" + tail;
					bodyTS.clear();
					bodyTS.insert(FriendType);
					break;
				}

				bodyList.clear();
				bodyList = MLTypeName2List(*SFit);
				bodyFst = bodyList.front() + bodyIdx;
				bodyList.pop_front();
				std::string newBody = bodyFst;
				while (!bodyList.empty()) {
					newBody += "|" + bodyList.front();
					bodyList.pop_front();
				}
				FriendType = head + newBody + tail;		
				bodyTS.insert(FriendType);
			}
		}
		TS.insert(bodyTS.begin(), bodyTS.end());
	}

	std::set<std::string> TS_copy;
	for (std::string ft: TS) {
		if (IsValidType(ft)) {
			TS_copy.insert(ft);
		}		
	}	

	TS = std::move(TS_copy);	

	std::string clearType;
	for (std::string ft: TS){
		if (ft.substr(ft.length()-1,1) == "&"){
			clearType = ft.substr(0, ft.length()-2);
			TS_copy.insert(clearType);
		}
	}
	TS.insert(TS_copy.begin(), TS_copy.end()); 

	if (FriendTyMap.find(Search4Type) == FriendTyMap.end()) {
		FriendTyMap[Search4Type] = TS;
	}
	else {
		FriendTyMap[Search4Type].insert(TS.begin(), TS.end());
	}

	return ;

}

//over
bool CallGraphPass::IsValidType(std::string ft){
	list<std::string> ftList = MLTypeName2List(ft);
	if (ftList.size() > 7) {
		return false;
	}

	std::string first = ftList.front();
	if (first.substr(first.length()-2, 2) != ")*") {
		return false;
	}

	ftList.pop_front();	
	std::string other, afterPop;
	std::size_t id1, id2;
	while (!ftList.empty()){
		other = ftList.front();
		if (other == "&") {
			ftList.pop_front();
			if (ftList.empty()) {
				return true;		
			}
			else {
				return false;
			}
		}
		else if(other.substr(0, 6) == "struct" || 
				 	other.substr(0, 5) == "array" || 
					other.substr(0, 6) == "vector"){
			ftList.pop_front();
			if (!ftList.empty()){
				afterPop= ftList.front();
				id1 = other.find("#");
				id2 = afterPop.find("#");
				if (id1 != std::string::npos && id2 !=std::string::npos && 
						other.substr(0,id1) == afterPop.substr(0,id2)) {					
					return false;
				}
			}

		}else{
			return false;
		}
	}
	return true;
}

//over
StrSet CallGraphPass::UpgradeTypeRelationshipMap(std::string key, bool first){
	StrSet S1, S2, S3;
	int S1_origSize;
	int S1_newSize;

	S1_origSize = 0;
	S1_newSize = 0;

	S2.insert(key);
	int loop = 0;
	while(!S2.empty()) {
		loop++;
		for (StrSet::iterator it2 = S2.begin(); it2 != S2.end(); it2++){
			std::string S2Ele = *it2;
			StrSet S2Friend = TypeRelationshipMap[S2Ele];

			for (std::string ft: S2Friend){
				if (S2Ele.substr(0,6) == "struct" 
				|| S2Ele.substr(0,5) == "array" 
				|| S2Ele.substr(0,6) == "vector"){
				if (ft.substr(0,6) == "struct"
					|| ft.substr(0,5) == "array"
					|| ft.substr(0,6) == "vector"
					|| ft.substr(0,5) == "union"){
						S3.insert(ft);
					}
				}
				else{
					if (!IsUnsupportedTypeStr(ft)) {
						S3.insert(ft);
					}
				}
			}
		}
		
		S1_origSize = S1.size();
		S1 = TypeSetMerge(S1, S2);
		S1_newSize = S1.size();

		if (loop > 1) {
			for (auto e: S1) {
				if (IsEscapingType(e)) {
					return S1;
				} 
			}
		}

		if (S1_origSize == S1_newSize) {
			// All friends of this key is in S1
			break;
		}else{
			S2 = S3;
		}
		
	}

	NewTypeRelationshipMap[key] = S1;
	return S1;
}

//over
StrSet CallGraphPass::TypeSetMerge(StrSet S1, StrSet S2) {
	for (auto str: S2) {
		S1.insert(str);
	}
	return S1;
}

//over
bool CallGraphPass::IsEscapingType(std::string TypeName) {
	if (EscapingSet.find(TypeName) != EscapingSet.end())
		return true;
	else
		return false;

}



bool CallGraphPass::doFinalization(Module *M){

	OP<<"Mapping declaration functions to actual ones...\n";

	for (auto CI : Ctx->CallSet){
		FuncSet FS;
		for (auto F : Ctx->Callees[CI]){
			if (F->getName().find("llvm") != std::string::npos) {
				Ctx->Callees.erase(CI);
				continue;
			}
		
			if (F->isDeclaration()) {
				F = Ctx->GlobalFuncMap[F->getGUID()];
				if (F) {
					FS.insert(F);
				}
			}
			else{
				FS.insert(F);
			}
		}
		if (FS.empty())
			continue;
		Ctx->Callees[CI] = FS;
	}
    

	for (auto pair : Ctx->Callees) {
		errs() << "Call site: ";
		pair.getFirst()->getDebugLoc().print(errs());
		errs() << "\n";
		errs() << "Targets: \n";
		for (auto func : pair.getSecond()) {
			errs() << func->getName().str() << "\n";
			//func->print(errs());
			Ctx->CalleeFuncSet.insert(func);
		}
	}
	return false;
}